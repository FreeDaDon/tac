"""Git operations. Every call is an argv list (no shell) with validated identifiers.

The orchestrator's git runs on trees an agent could edit, so git itself is treated as a boundary:
  - a minimal environment (no GitHub, Jev or Anthropic keys), so nothing git starts can read them;
  - settings that run programs are pinned on the command line, which outranks every config file;
  - repo-level config may only hold inert keys, so a filter, diff driver, credential helper, proxy
    or URL rewrite an agent added with `git config` is refused instead of obeyed;
  - in a worktree, GIT_DIR comes from the main checkout, never from the worktree's own `.git`
    pointer file, and a pointer that no longer matches is refused.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from .security import validate_branch_name
from .utils import base_branch, project_root, trees_dir


class GitError(RuntimeError):
    pass


PINNED_CONFIG = ("-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never")
_SAFE_REPO_KEY = re.compile(
    r"core\.(repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|precomposeunicode|symlinks)"
    r"|remote\.[^.\s]+\.(url|fetch)|branch\..+\.(remote|merge|rebase|vscode-merge-base)"
    r"|extensions\.worktreeconfig|user\.(name|email)|(pull|push|fetch|init|rerere|gc)\.[a-z]+"
)
_GIT_ENV_KEYS = ("PATH", "HOME", "USER", "LANG", "LC_ALL", "SSH_AUTH_SOCK")


def _worktree_admin_dir(root: Path, wt: Path) -> Path:
    """The main checkout's admin dir for a worktree, found from the main side (never from wt/.git)."""
    admin_root = root / ".git" / "worktrees"
    for admin in admin_root.iterdir() if admin_root.is_dir() else []:
        pointer = admin / "gitdir"
        if pointer.is_file() and Path(pointer.read_text().strip()).resolve() == wt / ".git":
            dot_git = wt / ".git"
            if dot_git.is_symlink() or not dot_git.is_file() or \
                    Path(dot_git.read_text().strip().removeprefix("gitdir:").strip()).resolve() != admin.resolve():
                raise GitError(f"refusing to run git: {dot_git} no longer points at {admin}")
            return admin
    raise GitError(f"refusing to run git: {wt} is not a worktree registered in {root}")


def _git_env(cwd: Path) -> dict[str, str]:
    env = {k: os.environ[k] for k in _GIT_ENV_KEYS if k in os.environ}
    env["GIT_TERMINAL_PROMPT"] = "0"
    root = project_root()
    trees = trees_dir().resolve()
    if cwd == trees or trees in cwd.parents:
        wt = trees / cwd.relative_to(trees).parts[0] if cwd != trees else cwd
        env["GIT_DIR"], env["GIT_WORK_TREE"] = str(_worktree_admin_dir(root, wt)), str(wt)
    elif cwd == root and (root / ".git").is_dir():
        env["GIT_DIR"], env["GIT_WORK_TREE"] = str(root / ".git"), str(root)
    return env


def _check_repo_config(cwd: Path, env: dict[str, str]) -> None:
    proc = subprocess.run(["git", *PINNED_CONFIG, "config", "--list", "--show-scope", "--no-includes"],
                          cwd=str(cwd), capture_output=True, text=True, timeout=30, env=env)
    for line in proc.stdout.splitlines():
        scope, _, entry = line.partition("\t")
        key = entry.split("=", 1)[0].lower()
        if scope in ("local", "worktree") and not _SAFE_REPO_KEY.fullmatch(key):
            raise GitError(f"refusing to run git: repo config key {key!r} is not on the allowlist "
                           "(it could run a program or redirect a push; remove it with `git config --unset`)")


def run_git(*args: str, cwd: str | Path | None = None, timeout: int = 120,
            text: bool = True) -> subprocess.CompletedProcess:
    where = Path(cwd or project_root()).resolve()
    env = _git_env(where)
    _check_repo_config(where, env)
    return subprocess.run(["git", *PINNED_CONFIG, *args], cwd=str(where), capture_output=True, text=text,
                          timeout=timeout, env=env)


def git(*args: str, cwd: str | Path | None = None, check: bool = True, timeout: int = 120) -> str:
    proc = run_git(*args, cwd=cwd, timeout=timeout)
    if check and proc.returncode != 0:
        raise GitError(f"git {' '.join(args)} failed: {proc.stderr.strip() or proc.stdout.strip()}")
    return proc.stdout.strip()


def has_remote(cwd: str | Path | None = None, remote: str = "origin") -> bool:
    return remote in git("remote", cwd=cwd, check=False).split()


def current_branch(cwd: str | Path | None = None) -> str:
    return git("rev-parse", "--abbrev-ref", "HEAD", cwd=cwd)


def base_ref(cwd: str | Path | None = None) -> str:
    """origin/<base> when a remote exists (after fetch), else the local base branch."""
    if has_remote(cwd):
        git("fetch", "origin", base_branch(), cwd=cwd, check=False, timeout=300)
        ref = f"origin/{base_branch()}"
        if git("rev-parse", "--verify", "--quiet", ref, cwd=cwd, check=False):
            return ref
    return base_branch()


def commit_all(message: str, cwd: str | Path) -> bool:
    """Stage and commit everything in the worktree. Returns False when there was nothing to commit."""
    git("add", "-A", cwd=cwd)
    if not git("status", "--porcelain", cwd=cwd):
        return False
    git("commit", "-m", message, cwd=cwd)
    return True


def push_branch(branch: str, cwd: str | Path) -> None:
    validate_branch_name(branch)
    if base_branch() == branch:
        raise GitError("refusing to push directly to the base branch")
    if not has_remote(cwd):
        return
    # a full refspec: the destination never depends on push/upstream config an agent could set
    git("push", "-u", "origin", f"refs/heads/{branch}:refs/heads/{branch}", cwd=cwd, timeout=300)


def diff_stat(cwd: str | Path) -> dict[str, int]:
    """Added/removed/files of the branch vs the base ref (KPI: size)."""
    out = git("diff", "--shortstat", f"{base_ref(cwd)}...HEAD", cwd=cwd, check=False)
    stats = {"files": 0, "added": 0, "removed": 0}
    for part in out.split(","):
        part = part.strip()
        num = int(part.split()[0]) if part and part.split()[0].isdigit() else 0
        if "file" in part:
            stats["files"] = num
        elif "insertion" in part:
            stats["added"] = num
        elif "deletion" in part:
            stats["removed"] = num
    return stats


def changed_files(cwd: str | Path) -> list[str]:
    """Every path the branch touched. --no-renames lists a rename's old path too, so moving a
    protected or test file away is seen."""
    out = git("diff", "--name-only", "--no-renames", f"{base_ref(cwd)}...HEAD", cwd=cwd, check=False)
    return [line for line in out.splitlines() if line.strip()]


def branch_diff(cwd: str | Path) -> str:
    """The whole branch diff (renames as delete + add). Callers that must bound it do so themselves."""
    return git("diff", "--no-renames", "--no-ext-diff", "--no-textconv", f"{base_ref(cwd)}...HEAD",
               cwd=cwd, check=False, timeout=300)
