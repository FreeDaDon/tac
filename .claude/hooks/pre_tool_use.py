#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""PreToolUse guard for Claude Code. FAILS CLOSED.

Contract (Claude Code hooks): JSON on stdin {session_id, tool_name, tool_input, cwd, ...}.
  exit 0 -> allow
  exit 2 -> block; stderr is shown to the agent as the reason
Malformed input or an internal error also exits 2: a guard that crashes open is not a guard.

This is a regex/token guard. It stops accidents and naive prompt-injection payloads; it is
NOT a sandbox (see docs/playbook/03-security-model.md). Run untrusted work in a disposable
container with no cloud credentials.
"""

from __future__ import annotations

import json
import os
import pwd
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

ALLOWED_ENV_FILES = {".env.sample", ".env.example", ".env.template"}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
PATH_TOOLS = WRITE_TOOLS | {"Read", "Grep", "Glob", "LS"}
# credentials: no tool may touch them
SENSITIVE_HOME_PATHS = [".ssh", ".aws/credentials", ".aws/config", ".config/gh", ".netrc", ".docker/config.json",
                        ".kube/config", ".config/gcloud", ".azure", ".gnupg", ".git-credentials",
                        ".config/git/credentials", ".claude/.credentials.json", ".claude/settings.json",
                        ".claude/settings.local.json", ".claude.json", ".npmrc", ".pypirc"]
# the operator's own shell, git and Claude Code config: Bash may not name them at all (file-tool writes outside
# the project are already blocked). Changing them would reach the operator's own interactive sessions.
OPERATOR_HOME_PATHS = [".claude", ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases",
                       ".profile", ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".gitconfig", ".config/git",
                       ".curlrc", ".wgetrc", ".config/systemd", ".config/fish"]
# home-only dotfiles, blocked by name in Bash wherever they appear ($H/.bashrc, cd ~ && ... .bashrc)
HOME_DOTFILES = {".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases", ".profile", ".zshrc",
                 ".zshenv", ".zprofile", ".zlogin", ".gitconfig", ".git-credentials", ".netrc", ".claude.json",
                 ".curlrc", ".wgetrc"}
LOG_MAX_CHARS = 500


class Blocked(Exception):
    pass


# ----------------------------------------------------------------------------- helpers
def project_dir(payload: dict) -> Path:
    root = os.environ.get("CLAUDE_PROJECT_DIR") or payload.get("cwd") or os.getcwd()
    return Path(root).resolve()


def normalize(command: str, lower: bool = True) -> str:
    """Lowercase, drop quotes/backslash escapes, collapse whitespace."""
    text = command.lower() if lower else command
    text = re.sub(r"[\"'\\]", "", text)
    return " ".join(text.split())


def segments(normalized: str) -> list[str]:
    """Split a normalized command on chaining/substitution operators."""
    parts = re.split(r"&&|\|\||;|\||\n|\$\(|`|\(|\)|&", normalized)
    return [p.strip() for p in parts if p.strip()]


def words(segment: str) -> list[str]:
    return re.findall(r"[^\s<>]+", segment)


def is_env_file(token: str) -> bool:
    name = token.rstrip("/").rsplit("/", 1)[-1]
    if name in ALLOWED_ENV_FILES:
        return False
    return name == ".env" or name.startswith(".env.")


def home_dirs() -> set[str]:
    """$HOME and the account's real home: agents may run with an isolated HOME, the operator's files do not move."""
    homes = {os.path.expanduser("~"), pwd.getpwuid(os.getuid()).pw_dir}
    return {str(Path(h).resolve()).lower() for h in homes if h}


def is_sensitive_path(raw: str, paths: list[str] = SENSITIVE_HOME_PATHS) -> bool:
    text = raw.strip().lower()
    if not text:
        return False
    # textual forms (~, $home) as they appear in shell commands
    for p in paths:
        for prefix in ("~/", "$home/", "${home}/"):
            if text.startswith(prefix + p) or f" {prefix}{p}" in f" {text}":
                return True
    try:
        resolved = str(Path(os.path.expanduser(raw)).resolve()).lower()
    except (OSError, RuntimeError):
        return True
    return any(resolved == f"{h}/{p}" or resolved.startswith(f"{h}/{p}/") for h in home_dirs() for p in paths)


# ----------------------------------------------------------------------------- bash rules
DESTRUCTIVE_PATTERNS: list[tuple[str, str]] = [
    (r"(^|\s)(sudo|doas)(\s|$)", "privilege escalation (sudo) is not allowed"),
    (r"(^|\s)chmod\s+(-[a-z]+\s+)*(0?777|a\+rwx|ugo\+rwx)(\s|$)", "chmod 777 is not allowed"),
    (r"(^|\s)git\s+(.*\s)?reset\s+(.*\s)?--hard(\s|$)", "git reset --hard is not allowed"),
    (r"(^|\s)(terraform|tofu)\s+(.*\s)?(apply|destroy)(\s|$)", "terraform apply/destroy must be run by a human"),
    (r"(^|\s)pulumi\s+(.*\s)?(up|destroy|update)(\s|$)", "pulumi up/destroy must be run by a human"),
    (r"(^|\s)aws\s+(.*\s)?iam\s+(delete|detach|remove)[a-z-]*", "destructive aws iam call"),
    (r"(^|\s)aws\s+(.*\s)?iam\s+put-[a-z-]*policy", "aws iam put-*-policy must be run by a human"),
    (r"(^|\s)aws\s+(.*\s)?s3\s+rb(\s|$)", "aws s3 rb is not allowed"),
    (r"(^|\s)aws\s+(.*\s)?s3\s+rm\s+.*--recursive", "recursive aws s3 rm is not allowed"),
    (r"(^|\s)gcloud\s+(.*\s)?delete(\s|$)", "gcloud delete is not allowed"),
    (r"(^|\s)az\s+(.*\s)?delete(\s|$)", "az delete is not allowed"),
    (r"(^|\s)kubectl\s+(.*\s)?delete(\s|$)", "kubectl delete is not allowed"),
    (r"(^|\s)dd\s+(.*\s)?of=/dev/", "dd to a device is not allowed"),
    (r"(^|\s)mkfs(\.[a-z0-9]+)?(\s|$)", "mkfs is not allowed"),
    (r"(^|\s)(shred|wipefs)(\s|$)", "disk wiping tools are not allowed"),
    (r">\s*/dev/(sd|nvme|hd|xvd|vd)", "writing to a block device is not allowed"),
]

# checked against the whole normalized command (pipes must survive)
PIPE_TO_SHELL = [
    r"(curl|wget)\b[^|]*\|\s*((sudo|env)\s+)?(ba|z|da|k|fi)?sh\b",
    r"(curl|wget)\b[^|]*\|\s*(python[0-9.]*|perl|ruby|node)(\s+-)?\s*($|[;&|)])",
    r"(ba|z|da|k)?sh\s+(-[a-z]+\s+)*<\(\s*(curl|wget)",
    r"(ba|z|da|k)?sh\s+-c\s+.*\$\(\s*(curl|wget)",
    r"(^|\s)(source|\.)\s+<\(\s*(curl|wget)",
]


NET_CLIENTS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "scp", "sftp", "ssh", "rsync"}
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "[::1]", "::1", "0.0.0.0"}  # noqa: S104 - a host name, not a bind
# a schemeless host argument (evil.com, user@localhost:22/x); userinfo never spans / ? # or a backslash
HOST_TOKEN = re.compile(
    r"^(?:[^@/?#\\\s]+@)?"
    r"(\[[0-9a-f:.]+\]|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}|localhost)(?::\d+)?(?:[/:?#\\]|$)")
# Options that send traffic somewhere other than the URL on the command line (proxies, DNS/connect overrides,
# config files, jump hosts) or run a command. Per client: (short letters, short letters that take a value,
# long options). A short option's value may be attached (-xhost), so scanning a group stops at the first
# letter that takes a value. wget accepts unambiguous long prefixes (--exec), so long names match by prefix.
NET_FORBIDDEN_FLAGS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "curl": ("xK", "AbcCdDeEFHKmoPQrtTuUwxXyYz",
             ("--proxy", "--preproxy", "--connect-to", "--resolve", "--doh-url", "--dns-servers", "--config",
              "--socks4", "--socks4a", "--socks5", "--socks5-hostname", "--unix-socket", "--abstract-unix-socket")),
    "wget": ("eiB", "aABDeiIlOoPQRtTUwX", ("--execute", "--input-file", "--base", "--config")),
    "nc": ("xX", "iIMmOpqsTVwXx", ("--proxy",)),
    "ssh": ("JFoWLRD", "BbcDEeFIiJLlmOopQRSWw", ()),
    "scp": ("JFoS", "cDFiJloPS", ()),
    "sftp": ("JFoSD", "BbcDFiJloPRS", ()),
    "rsync": ("e", "eBfMT", ("--rsh", "--rsync-path")),
}
NET_FORBIDDEN_FLAGS["ncat"] = NET_FORBIDDEN_FLAGS["netcat"] = NET_FORBIDDEN_FLAGS["nc"]
# proxy/config environment for any client, set inline (HTTPS_PROXY=x curl ...) or exported earlier in the command
PROXY_ENV = re.compile(r"(^|[\s;&|(])(export\s+)?(https?|ftp|all|socks)_proxy\s*=|\b(curl_home|wgetrc|curlrc)\s*=", re.I)


def url_host(url: str) -> str:
    """Host of a scheme URL, or "" when it cannot be trusted. Userinfo is only valid before the first / ? #,
    and parsers disagree about backslashes and stray @, so a URL with either in its authority is rejected."""
    authority = re.split(r"[/?#]", url.split("://", 1)[-1], maxsplit=1)[0]
    if "@" in authority or "\\" in authority:
        return ""
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def is_loopback_url(url: str) -> bool:
    url = url.strip()
    return url_host(url if "://" in url else f"http://{url}") in LOOPBACK_HOSTS


def _arg_host(arg: str) -> str | None:
    """The host a network-client argument names, or None if it is not a host/URL argument."""
    if "://" in arg:
        return url_host(arg)
    # a quoted header such as "content-type: application/json" is not host:path; hosts have no spaces
    m = HOST_TOKEN.match(arg) or (REMOTE_COPY_ARG.match(arg) if " " not in arg else None)
    return m.group(1) if m else None


def _option_values(cmd: str, args: list[str]) -> set[int]:
    """Indexes of separate short-option values (curl -o out.json): a file name there is not a host."""
    takes_value = NET_FORBIDDEN_FLAGS.get(cmd, ("", "", ()))[1]
    return {i + 1 for i, a in enumerate(args)
            if a.startswith("-") and not a.startswith("--") and len(a) > 1 and a[-1] in takes_value
            and not any(ch in takes_value for ch in a[1:-1])}


def _forbidden_flag(cmd: str, args: list[str]) -> str | None:
    short, takes_value, longs = NET_FORBIDDEN_FLAGS.get(cmd, ("", "", ()))
    for a in args:
        if a.startswith("--"):
            name = a.split("=", 1)[0]
            if len(name) > 3 and any(f.startswith(name) for f in longs):
                return a
        elif a.startswith("-") and len(a) > 1:
            for ch in a[1:]:
                if ch in short:
                    return a
                if ch in takes_value:
                    break
    return None


COMMAND_PREFIXES = {"env", "nohup", "time", "command", "exec", "xargs", "timeout", "nice", "stdbuf", "sudo", "doas"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
WHOLE_QUOTED = re.compile(r"""(?<![^\s=(|;&])(["'])(.*?)\1(?=$|[\s;|&)])""", re.DOTALL)
ARG_PLACEHOLDER = re.compile(r"__arg(\d+)__")
LOCAL_CAPABLE_COPIERS = {"scp", "rsync"}
REMOTE_COPY_ARG = re.compile(r"^(?:[^@/\s:]+@)?(\[[0-9a-f:.]+\]|[a-z0-9][a-z0-9.-]*)::?(?!//)")
HEREDOC = re.compile(r"(?P<head>[^\n]*?)<<-?[ \t]*(?P<q>['\"]?)(?P<tag>\w+)(?P=q)(?P<rest>[^\n]*)\n(?P<body>.*?)\n[ \t]*(?P=tag)[ \t]*(?=\n|$)",
                     re.DOTALL)


def _drop_literal_heredocs(command: str, depth: int) -> str:
    """A quoted heredoc (<<'EOF') fed to a non-shell is literal data, like a quoted argument.
    A heredoc fed to a shell is a script and is checked; an unquoted one can expand $(...), so it stays."""
    def replace(m: re.Match[str]) -> str:
        segs = segments(normalize(m.group("head").lower()))
        cmd = _command_word(segs[-1])[0] if segs else ""
        if cmd in SHELLS and depth < 3:
            check_network(m.group("body"), depth + 1)
            return m.group("head") + m.group("rest")
        if m.group("q"):
            return m.group("head") + m.group("rest")
        return m.group(0)

    return HEREDOC.sub(replace, command)


def _command_word(seg: str) -> tuple[str, list[str]]:
    toks = words(seg)
    i = 0
    while i < len(toks) and (toks[i].lower() in COMMAND_PREFIXES or "=" in toks[i] or toks[i].startswith("-")
                             or toks[i].isdigit()):
        i += 1
    return (toks[i].rsplit("/", 1)[-1].lower(), toks[i + 1:]) if i < len(toks) else ("", [])


def check_network(command: str, depth: int = 0) -> None:
    """Network clients may only talk to loopback: agents test the local app, they never fetch or upload.

    A whole quoted argument is data (a grep pattern, a commit message), so it is masked before the
    command is split, except the script of `bash -c "..."`, which is checked recursively. Quotes
    inside a word (c"ur"l) are still stripped, so they cannot hide the command name."""
    inner: list[str] = []

    def mask(m: re.Match[str]) -> str:
        inner.append(m.group(2))
        return f" __arg{len(inner) - 1}__ "

    def unmask(arg: str) -> str:
        m = ARG_PLACEHOLDER.fullmatch(arg)
        return inner[int(m.group(1))] if m else arg

    # case is kept: curl -x (proxy) and -X (method) are different options
    masked = normalize(WHOLE_QUOTED.sub(mask, _drop_literal_heredocs(command, depth)), lower=False)
    for seg in segments(masked):
        cmd, args = _command_word(seg)
        if cmd in SHELLS and "-c" in args and depth < 3:
            pos = args.index("-c") + 1
            if pos < len(args):
                check_network(unmask(args[pos]), depth + 1)
        if cmd not in NET_CLIENTS:
            continue
        if PROXY_ENV.search(normalize(command)):
            raise Blocked("proxy/config environment variables for network clients are not allowed")
        plain = [unmask(a).strip() for a in args]
        if flag := _forbidden_flag(cmd, plain):
            raise Blocked(f"{cmd} {flag.split('=', 1)[0]} can send traffic off loopback or run a command; not allowed")
        # in-word quotes around a backslash (evil.com"\\@"localhost) vanish in normalize but reach the client
        if re.search(r"\\[\"']*@", command):
            raise Blocked("backslash before @ in a network client argument is not allowed")
        values = _option_values(cmd, plain)
        plain = [a.lower() for i, a in enumerate(plain) if i not in values]
        if cmd in LOCAL_CAPABLE_COPIERS:
            plain = [a for a in plain if a.startswith("rsync://") or REMOTE_COPY_ARG.match(a)]
            if not plain:
                continue
        hosts = [h for a in plain if (h := _arg_host(a)) is not None]
        if not hosts or any(h not in LOOPBACK_HOSTS for h in hosts):
            raise Blocked("network clients may only reach localhost; outbound transfers are not allowed")


def check_rm(seg: str) -> None:
    toks = words(seg)
    for i, tok in enumerate(toks):
        if tok.rsplit("/", 1)[-1] != "rm":
            continue
        recursive = force = False
        targets: list[str] = []
        for arg in toks[i + 1:]:
            if arg == "--":
                continue
            if arg.startswith("--"):
                recursive |= arg == "--recursive"
                force |= arg == "--force"
            elif arg.startswith("-"):
                recursive |= "r" in arg[1:]
                force |= "f" in arg[1:]
            else:
                targets.append(arg)
        if recursive and force:
            raise Blocked("rm with recursive+force flags is not allowed; delete specific files instead")
        if recursive and any(t in ("/", "/*", "~", "~/", "$home", "${home}", "*", ".", "./", "..", "../") for t in targets):
            raise Blocked("recursive rm on a root/home/cwd/wildcard path is not allowed")


def check_find(seg: str) -> None:
    toks = words(seg)
    if not toks or toks[0].rsplit("/", 1)[-1] != "find":
        return
    destructive = "-delete" in toks or ("-exec" in toks and any(t.rsplit("/", 1)[-1] == "rm" for t in toks))
    if not destructive:
        return
    roots = [t for t in toks[1:] if not t.startswith("-")][:1]
    if not roots or roots[0] in ("/", "/*", "~", "~/", "$home", "${home}") or roots[0].startswith(("/", "~")):
        raise Blocked("find -delete/-exec rm outside the project is not allowed")


GIT_OPTS_WITH_VALUE = {"-c", "-C", "--git-dir", "--work-tree", "--namespace", "--config-env", "--exec-path"}
# config keys an agent may not set (git config or git -c): credential helpers leak or store tokens, aliases
# rename blocked subcommands, the rest run commands inside the orchestrator's own git calls
GIT_BLOCKED_CONFIG = re.compile(r"^(credential\.|alias\.|include\.|includeif\.|core\.(fsmonitor|hookspath|sshcommand|"
                                r"pager|editor|askpass|gitproxy)|remote\.|url\.|push\.|branch\.)")


def _command_args(toks: list[str], name: str) -> list[str] | None:
    """Arguments after the first token named `name` (by basename), or None if the segment does not run it."""
    for i, tok in enumerate(toks):
        if tok.rsplit("/", 1)[-1] == name:
            return toks[i + 1:]
    return None


def pipeline_agent() -> bool:
    """True inside an agent the TAC orchestrator started (ClaudeRunner sets TAC_AGENT_RUN in the
    claude process, which passes it to this hook; the agent's own shell cannot change it). The
    agent-only rules below (no push, no gh writes, no git config, no home config, no web) would
    otherwise also lock the operator out of their own interactive sessions in this repo."""
    return bool(os.environ.get("TAC_AGENT_RUN"))


PROTECTED_BRANCHES = {"main", "master"}


def _push_destinations(rest: list[str]) -> list[str]:
    """Destination branch of every refspec: +src:dst, src (same name), refs/heads/x or heads/x."""
    refspecs = [a for a in rest if not a.startswith("-")][1:]  # the first positional is the remote
    return [a.lstrip("+").rsplit(":", 1)[-1].removeprefix("refs/").removeprefix("heads/") for a in refspecs]


def check_git(seg: str) -> None:
    args = _command_args(words(seg), "git")
    if args is None:
        return
    config: list[str] = []
    i = 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] in GIT_OPTS_WITH_VALUE:
            if args[i] == "-c" and i + 1 < len(args):
                config.append(args[i + 1])
            i += 2
        else:
            i += 1
    sub, rest = (args[i], args[i + 1:]) if i < len(args) else ("", [])
    if sub in ("push", "send-pack") and pipeline_agent():
        raise Blocked("agents do not push; the orchestrator pushes the branch and opens the PR")
    if sub == "push":
        if any(a in ("-f", "--force", "--mirror", "--delete", "-d", "--all") or a.startswith("--force")
               or (a.startswith("-") and not a.startswith("--") and "f" in a[1:]) or a.startswith("+") for a in rest):
            raise Blocked("force/mirror/delete/all pushes are not allowed")
        if PROTECTED_BRANCHES & set(_push_destinations(rest)):
            raise Blocked("pushing directly to main/master is not allowed; open a PR")
    if sub == "clean":
        flags = "".join(a[1:] for a in rest if a.startswith("-") and not a.startswith("--"))
        if ("f" in flags or "--force" in rest) and ("d" in flags or "x" in flags):
            raise Blocked("git clean -fd/-fx is not allowed")
    if not pipeline_agent():
        return
    if sub == "credential" or sub.startswith("credential-"):
        raise Blocked("git credential helpers expose GitHub tokens; not allowed")
    if sub == "config":
        if any(a in ("--global", "--system") for a in rest):
            raise Blocked("git config --global/--system changes the operator's git setup; not allowed")
        config += [a for a in rest if not a.startswith("-")][:1]
    if any(GIT_BLOCKED_CONFIG.match(c) for c in config):
        raise Blocked("setting git credential/alias/remote/push/hook config is not allowed")


GH_BLOCKED = {("pr", "merge"), ("repo", "delete"), ("repo", "archive"), ("repo", "rename"), ("repo", "edit")}
GH_BLOCKED_GROUPS = {"secret", "variable", "ssh-key", "gpg-key", "alias", "extension", "ext"}


def check_gh(seg: str) -> None:
    """gh may read; it may not print tokens, merge, delete, change secrets or write through the API."""
    args = _command_args(words(seg), "gh")
    if args is None or not pipeline_agent():
        return
    pos = [a for a in args if not a.startswith("-")]
    group, action = (pos + ["", ""])[:2]
    if group == "auth" and (action != "status" or any(a in ("-t", "--show-token") for a in args)):
        raise Blocked("gh auth can print or change GitHub credentials; not allowed")
    if (group, action) in GH_BLOCKED or group in GH_BLOCKED_GROUPS:
        raise Blocked(f"gh {group} {action} is not allowed for agents")
    if group == "api":
        # the command is lowercased, so -X/-F arrive as -x/-f; fields without an explicit GET imply POST
        method = ""
        for j, a in enumerate(args):
            if a in ("-x", "--method") and j + 1 < len(args):
                method = args[j + 1]
            elif a.startswith(("--method=", "-x")):
                method = a.split("=", 1)[1] if a.startswith("--") else a[2:]
        fields = any(a.startswith(("-f", "--field", "--raw-field", "--input")) for a in args)
        if (method or ("post" if fields else "get")) != "get":
            raise Blocked("gh api may only GET; writes go through the orchestrator")


def check_home_paths(norm: str) -> None:
    """The operator's shell/git/Claude Code config is off limits to Bash, by path, by name, or via cd ~."""
    for tok in words(re.sub(r"[|;&()`=]", " ", norm)):
        if is_sensitive_path(tok, OPERATOR_HOME_PATHS) or tok.rstrip("/").rsplit("/", 1)[-1] in HOME_DOTFILES:
            raise Blocked(f"changing the operator's home config ({tok!r}) is not allowed")
    for seg in segments(norm):
        toks = words(seg)
        if toks and toks[0] in ("cd", "pushd"):
            target = toks[1] if len(toks) > 1 else "~"
            try:
                resolved = str(Path(os.path.expanduser(target.replace("${home}", "~").replace("$home", "~"))).resolve())
            except (OSError, RuntimeError):
                resolved = ""
            if resolved.lower() in home_dirs() or target in ("~", "~/"):
                raise Blocked("cd into the home directory is not allowed; stay in the project")


def check_bash(command: str) -> None:
    if not isinstance(command, str):
        raise Blocked("malformed Bash tool_input.command")
    norm = normalize(command)
    for pat in PIPE_TO_SHELL:
        if re.search(pat, norm):
            raise Blocked("piping downloaded content into an interpreter is not allowed")
    for tok in words(re.sub(r"[|;&()`=]", " ", norm)):
        if is_env_file(tok):
            raise Blocked(f"access to secret env file {tok!r} is not allowed (use .env.sample)")
        if is_sensitive_path(tok):
            raise Blocked(f"access to credential path {tok!r} is not allowed")
    if pipeline_agent():
        check_home_paths(norm)
    check_network(command)
    for seg in segments(norm):
        check_rm(seg)
        check_find(seg)
        check_git(seg)
        check_gh(seg)
        for pat, reason in DESTRUCTIVE_PATTERNS:
            if re.search(pat, seg):
                raise Blocked(reason)


# ----------------------------------------------------------------------------- file-tool rules
def tool_paths(tool_input: dict) -> list[str]:
    out = []
    for key in ("file_path", "notebook_path", "path"):
        val = tool_input.get(key)
        if val is not None:
            if not isinstance(val, str):
                raise Blocked(f"malformed tool_input.{key}")
            out.append(val)
    return out


def check_file_tool(tool_name: str, tool_input: dict, root: Path, cwd: Path) -> None:
    paths = tool_paths(tool_input)
    if tool_name in WRITE_TOOLS and not paths:
        raise Blocked(f"{tool_name} without a file path")
    glob_pat = tool_input.get("pattern") if tool_name == "Glob" else tool_input.get("glob")
    if isinstance(glob_pat, str) and is_env_file(glob_pat.split("*")[-1] or "x"):
        raise Blocked("globbing for .env files is not allowed")
    for raw in paths:
        if is_env_file(raw):
            raise Blocked(f"access to secret env file {raw!r} is not allowed (use .env.sample)")
        if is_sensitive_path(raw):
            raise Blocked(f"access to credential path {raw!r} is not allowed")
        if tool_name in WRITE_TOOLS:
            p = Path(os.path.expanduser(raw))
            full = Path(os.path.realpath(p if p.is_absolute() else cwd / p))
            if full != root and root not in full.parents:
                raise Blocked(f"write outside the project directory is not allowed: {full}")


# ----------------------------------------------------------------------------- web / MCP tools
URL_KEY = re.compile(r"(url|uri|href|endpoint)$", re.I)
SCHEME_URL = re.compile(r"[a-z][a-z0-9+.-]*://[^\s'\"`)]*", re.I)


def _strings(value: object, key: str = "") -> list[tuple[str, str]]:
    if isinstance(value, str):
        return [(key, value)]
    if isinstance(value, dict):
        return [s for k, v in value.items() for s in _strings(v, str(k))]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v, key)]
    return []


def check_url_tool(tool_name: str, tool_input: dict) -> None:
    """Everything that is not Bash or a file tool: WebSearch never, WebFetch and URL arguments loopback only.
    Browser tools (Playwright MCP) run page JavaScript and type text, so every URL in any argument counts."""
    if tool_name == "WebSearch":
        raise Blocked("web search is not allowed; agents only test the local app")
    browser = tool_name.startswith("mcp__") and ("browser" in tool_name or "playwright" in tool_name)
    for key, val in _strings(tool_input):
        urls = SCHEME_URL.findall(val) if browser else []
        if URL_KEY.search(key):
            urls.append(val)
        for url in urls:
            if not is_loopback_url(url):
                raise Blocked(f"{tool_name} may only reach localhost, not {url[:80]!r}")


# ----------------------------------------------------------------------------- logging + main
def log_decision(payload: dict | None, decision: str, reason: str) -> None:
    try:
        root = Path(os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
        log_dir = root / "agent" / "hook_logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        tool_input = (payload or {}).get("tool_input") if isinstance(payload, dict) else None
        summary = ""
        if isinstance(tool_input, dict):
            summary = str(tool_input.get("command") or tool_input.get("file_path") or tool_input.get("path") or "")
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "session_id": (payload or {}).get("session_id", "") if isinstance(payload, dict) else "",
            "tool_name": (payload or {}).get("tool_name", "") if isinstance(payload, dict) else "",
            "decision": decision,
            "reason": reason,
            "input": summary[:LOG_MAX_CHARS],
        }
        with open(log_dir / "pre_tool_use.jsonl", "a") as fh:
            fh.write(json.dumps(entry) + "\n")
    except Exception:  # noqa: BLE001, S110 - logging is best effort, the decision is not
        pass


def decide(payload: object) -> None:
    if not isinstance(payload, dict):
        raise Blocked("malformed hook payload (expected JSON object)")
    tool_name = payload.get("tool_name")
    tool_input = payload.get("tool_input")
    if not isinstance(tool_name, str) or not tool_name or not isinstance(tool_input, dict):
        raise Blocked("malformed hook payload (tool_name/tool_input)")
    root = project_dir(payload)
    raw_cwd = payload.get("cwd")
    cwd = Path(raw_cwd).resolve() if isinstance(raw_cwd, str) and raw_cwd else root
    if tool_name == "Bash":
        check_bash(tool_input.get("command"))
    elif tool_name in PATH_TOOLS:
        check_file_tool(tool_name, tool_input, root, cwd)
    elif pipeline_agent():
        check_url_tool(tool_name, tool_input)


def main() -> int:
    payload = None
    try:
        payload = json.loads(sys.stdin.read())
        decide(payload)
    except Blocked as exc:
        log_decision(payload, "block", str(exc))
        print(f"BLOCKED by pre_tool_use hook: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - fail closed on anything unexpected
        log_decision(payload, "block", f"hook error: {type(exc).__name__}")
        print(f"BLOCKED by pre_tool_use hook: malformed input or hook error ({type(exc).__name__})", file=sys.stderr)
        return 2
    log_decision(payload, "allow", "")
    return 0


if __name__ == "__main__":
    sys.exit(main())
