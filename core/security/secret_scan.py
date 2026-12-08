"""Regex + entropy secret scanner. Findings never contain the secret itself: only a redacted prefix,
its length and a sha256 fingerprint (which is what `.secretsallow` matches on)."""

from __future__ import annotations

import fnmatch
import hashlib
import math
import os
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.common import AnalysisReport, Finding, FindingSeverity

TOOL = "secret_scan"
ALLOWLIST_FILENAME = ".secretsallow"
SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "trees", "dist", "__pycache__", ".mypy_cache",
                       ".ruff_cache", ".pytest_cache"})
SKIP_PATH_PARTS: tuple[tuple[str, ...], ...] = (("agent", "runs"), ("agent", "reports"))
DEFAULT_MAX_BYTES = 1_000_000
DEFAULT_ENTROPY_THRESHOLD = 3.5


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    title: str
    severity: FindingSeverity
    pattern: re.Pattern[str]
    group: int = 0  # regex group holding the secret value


RULES: tuple[SecretRule, ...] = (
    SecretRule("SECRET-AWS-ACCESS-KEY", "AWS access key id", "critical",
               re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"), 1),
    SecretRule("SECRET-GITHUB-TOKEN", "GitHub token", "high",
               re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"), 1),
    SecretRule("SECRET-ANTHROPIC-KEY", "Anthropic API key", "high",
               re.compile(r"\b(sk-ant-[A-Za-z0-9_\-]{20,})"), 1),
    SecretRule("SECRET-OPENAI-KEY", "OpenAI API key", "high",
               re.compile(r"\b(sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,})"), 1),
    SecretRule("SECRET-SLACK-TOKEN", "Slack token", "high",
               re.compile(r"\b(xox[abposr]-[A-Za-z0-9\-]{10,})"), 1),
    SecretRule("SECRET-PRIVATE-KEY", "Private key block", "critical",
               re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)"), 1),
)
GENERIC_RULE_ID = "SECRET-GENERIC-HIGH-ENTROPY"
_SECRET_KEY = re.compile(
    r"(?i)secret|token|passwd|password|api[_\-]?key|access[_\-]?key|private[_\-]?key|credential"
    r"|(?:^|[_\-.])(?:key|pat)$")
# The key is a whole identifier token (lookbehind + possessive run), so matching stays linear on any input.
_KEY = r"(?<![A-Za-z0-9_.\-])([A-Za-z0-9_.\-]{1,128}+)[\"']?\s*+[:=]\s*+"
_GENERIC_ASSIGNMENT = re.compile(_KEY + r"[\"']([A-Za-z0-9+/=_\-.~]{16,}+)[\"']")
_UNQUOTED_ASSIGNMENT = re.compile(_KEY + r"([^\s\"'`,;]{8,}+)")
_PLACEHOLDER = re.compile(r"(?i)(example|placeholder|changeme|your[_\-]|xxx|dummy|\$\{|<)")
_SECRET_CHARS = re.compile(r"[A-Za-z0-9+/=_\-.~]{16,}")
# `settings.API_TOKEN`, `get_api_token`: references to a secret, not a secret.
_IDENTIFIER = re.compile(r"[A-Za-z_]+(?:\.[A-Za-z_]+)*|[a-z][a-z0-9]*(?:_[a-z0-9]+)+|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")


@dataclass(frozen=True)
class SecretMatch:
    rule_id: str
    title: str
    severity: FindingSeverity
    path: str
    line: int
    secret: str = field(repr=False)
    entropy: float

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.secret)


@dataclass(frozen=True)
class Allowlist:
    path_globs: tuple[str, ...] = ()
    fingerprints: frozenset[str] = frozenset()
    ignored_globs: tuple[str, ...] = ()

    def reason(self, rel_path: str, fp: str) -> str | None:
        """Why a match is suppressed ("fingerprint" or "glob"), or None when it is not."""
        if fp in self.fingerprints:
            return "fingerprint"
        return "glob" if any(fnmatch.fnmatch(rel_path, g) for g in self.path_globs) else None

    def allows(self, rel_path: str, fp: str) -> bool:
        return self.reason(rel_path, fp) is not None


def shannon_entropy(value: str) -> float:
    """Bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:16]


def redact(secret: str) -> str:
    return f"{secret[:4]}…({len(secret)} chars)"


def redact_secrets(text: str) -> str:
    """Replace every known-format secret in `text` with a `[REDACTED:<rule>]` marker (for evidence and samples)."""
    for rule in RULES:
        def repl(m: re.Match[str], rule: SecretRule = rule) -> str:
            return m.group(0).replace(m.group(rule.group), f"[REDACTED:{rule.rule_id}]")

        text = rule.pattern.sub(repl, text)

    def redact_generic(m: re.Match[str]) -> str:
        if not _SECRET_KEY.search(m.group(1)) or _PLACEHOLDER.search(m.group(2)) or "[REDACTED:" in m.group(2):
            return m.group(0)
        if m.re is _UNQUOTED_ASSIGNMENT and not _mixed_charset(m.group(2)):
            return m.group(0)
        return m.group(0).replace(m.group(2), "[REDACTED:GENERIC]")

    return _UNQUOTED_ASSIGNMENT.sub(redact_generic, _GENERIC_ASSIGNMENT.sub(redact_generic, text))


def parse_allowlist(text: str) -> Allowlist:
    """Lines are path globs (relative to the allowlist's directory) or `fingerprint:<hex16>`; `#` comments.
    A glob made only of wildcards (`*`, `**/*`) would silence the whole scan, so it is ignored and reported."""
    globs: list[str] = []
    ignored: list[str] = []
    fps: set[str] = set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("fingerprint:"):
            fps.add(line.removeprefix("fingerprint:").strip().lower())
        elif re.fullmatch(r"[*?/.]*", line):
            ignored.append(line)
        else:
            globs.append(line.rstrip("/"))
    return Allowlist(tuple(globs), frozenset(fps), tuple(ignored))


def find_allowlist(scan_root: Path) -> Path | None:
    """The `.secretsallow` at the scan root itself. Ancestors are not searched: a file found by walking up from an
    agent-controlled input is not trusted. Pass `allowlist=` explicitly to use one from a trusted location."""
    candidate = scan_root / ALLOWLIST_FILENAME
    return candidate if candidate.is_file() and not candidate.is_symlink() else None


def scan_text(text: str, path: str = "", entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD) -> list[SecretMatch]:
    matches: list[SecretMatch] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        matched_spans: list[tuple[int, int]] = []
        for rule in RULES:
            for m in rule.pattern.finditer(line):
                secret = m.group(rule.group)
                matched_spans.append(m.span(rule.group))
                matches.append(SecretMatch(rule.rule_id, rule.title, rule.severity, path, line_no, secret,
                                           round(shannon_entropy(secret), 3)))
        # Quoted (`key = "v"`) and env/shell/YAML style unquoted (`API_KEY=v`, `password: v`) assignments.
        for m in (*_GENERIC_ASSIGNMENT.finditer(line), *_UNQUOTED_ASSIGNMENT.finditer(line)):
            secret = m.group(2)
            start, end = m.span(2)
            if not _SECRET_KEY.search(m.group(1)) or any(s < end and start < e for s, e in matched_spans) \
                    or _PLACEHOLDER.search(secret):
                continue
            if m.re is _UNQUOTED_ASSIGNMENT and (not _SECRET_CHARS.fullmatch(secret) or _IDENTIFIER.fullmatch(secret)):
                continue  # `os.getenv(...)`, `$VAR`, URLs, identifiers
            entropy = shannon_entropy(secret)
            if entropy >= entropy_threshold and _mixed_charset(secret):
                matches.append(SecretMatch(GENERIC_RULE_ID, f"High-entropy value assigned to `{m.group(1)}`",
                                           "high", path, line_no, secret, round(entropy, 3)))
    return matches


def _mixed_charset(value: str) -> bool:
    """Generated secrets mix character classes; identifiers like `my-app-token-key` do not."""
    classes = (str.islower, str.isupper, str.isdigit)
    return sum(any(test(c) for c in value) for test in classes) >= 2


def _is_skipped_dir(rel_parts: tuple[str, ...]) -> bool:
    if rel_parts and rel_parts[-1] in SKIP_DIRS:
        return True
    return any(rel_parts[i : i + len(seq)] == seq for seq in SKIP_PATH_PARTS for i in range(len(rel_parts)))


def iter_files(root: Path, prune_vendored: bool = True, pruned: list[str] | None = None) -> Iterator[Path]:
    """Deterministically walk `root`, never following symlinks. Vendored/ephemeral directories (SKIP_DIRS) are pruned
    and recorded in `pruned`; with `prune_vendored=False` only `.git` is."""
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        base = Path(dirpath)
        rel = base.relative_to(root).parts
        skip = [d for d in dirnames if (_is_skipped_dir((*rel, d)) if prune_vendored else d == ".git")]
        if pruned is not None:
            pruned.extend(Path(*rel, d).as_posix() for d in skip)
        dirnames[:] = sorted(d for d in dirnames if d not in skip)
        for name in sorted(filenames):
            if not (base / name).is_symlink():
                yield base / name


def read_text_file(path: Path, max_bytes: int = DEFAULT_MAX_BYTES, allow_binary: bool = False) -> str | None:
    """File contents, or None for oversized / unreadable files, and for binary ones (a null byte in the first 8 KB)
    unless `allow_binary` (then the bytes are decoded with replacement characters and scanned like text)."""
    try:
        if path.stat().st_size > max_bytes:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192] and not allow_binary:
        return None
    return data.decode("utf-8", errors="replace")


def is_binary_text(text: str) -> bool:
    return "\x00" in text[:8192]


def _to_finding(match: SecretMatch, location_path: str) -> Finding:
    return Finding(
        rule_id=match.rule_id,
        title=match.title,
        severity=match.severity,
        category="secret",
        resource=location_path,
        location=f"{location_path}:{match.line}",
        evidence={"redacted": redact(match.secret), "length": len(match.secret),
                  "fingerprint": match.fingerprint, "entropy": match.entropy},
        recommendation="Revoke and rotate the credential, remove it from history, load it from the environment. "
        f"If it is a known test value, add `fingerprint:{match.fingerprint}` to {ALLOWLIST_FILENAME}.",
    )


def scan_paths(
    paths: Iterable[Path],
    allowlist: Allowlist | None = None,
    allowlist_root: Path | None = None,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> tuple[list[Finding], dict[str, Any]]:
    """Scan files/directories. Allowlist globs are matched against paths relative to `allowlist_root`.

    Binary files are scanned too (a key inside a sqlite file or a null-prefixed file is still a leak). A file over
    `max_bytes` is not read; it becomes a SECRET-SCAN-SKIPPED finding so the gap is visible (a path glob can
    suppress it). Vendored/ephemeral directories (SKIP_DIRS: node_modules, .venv, dist, ...) are pruned for speed
    and listed in the `dirs_skipped` metric, not reported as findings: the pipeline gate fails on any finding,
    and every installed worktree has them."""
    findings: list[Finding] = []
    stats: dict[str, Any] = {"files_scanned": 0, "files_skipped": 0, "suppressed": 0, "suppressed_by_fingerprint": 0,
                             "suppressed_by_glob": 0}
    pruned: list[str] = []
    for top in paths:
        for file in iter_files(top, pruned=pruned):
            rel_to_allow = _relative(file, allowlist_root)
            display = _relative(file, top if top.is_dir() else top.parent)
            text = read_text_file(file, max_bytes, allow_binary=True)
            if text is None:
                stats["files_skipped"] += 1
                if allowlist and allowlist.reason(rel_to_allow, "") == "glob":
                    stats["suppressed"] += 1
                    stats["suppressed_by_glob"] += 1
                else:
                    findings.append(_skipped_finding(display, max_bytes))
                continue
            stats["files_scanned"] += 1
            for match in scan_text(text, display, entropy_threshold):
                reason = allowlist.reason(rel_to_allow, match.fingerprint) if allowlist else None
                if reason:
                    stats["suppressed"] += 1
                    stats[f"suppressed_by_{reason}"] += 1
                    continue
                findings.append(_to_finding(match, display))
    stats["dirs_skipped"] = pruned
    return findings, stats


def _skipped_finding(display: str, max_bytes: int) -> Finding:
    return Finding(rule_id="SECRET-SCAN-SKIPPED", title=f"File not scanned: larger than {max_bytes} bytes or unreadable",
                   severity="medium", category="coverage", resource=display, location=display,
                   evidence={"max_bytes": max_bytes},
                   recommendation="Scan it with a higher max_bytes, remove it, or allowlist its exact path.")


def _relative(path: Path, root: Path | None) -> str:
    if root is None:
        return path.as_posix()
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def analyze_file(
    path: Path,
    allowlist: Path | str | None = None,
    use_allowlist: bool = True,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    allowlist_root: Path | str | None = None,
    **opts: Any,
) -> AnalysisReport:
    """Scan a file or directory. By default only a `.secretsallow` at the scan root (the directory, or a file's own
    directory) is applied; `allowlist=` names a trusted allowlist explicitly. Its globs are relative to its own
    directory, or to `allowlist_root` (e.g. a worktree judged by the main checkout's allowlist)."""
    path = Path(path)
    allow_file = Path(allowlist) if allowlist else find_allowlist((path if path.is_dir() else path.parent).resolve())
    allow = parse_allowlist(allow_file.read_text(encoding="utf-8")) if (use_allowlist and allow_file) else None
    glob_root = Path(allowlist_root).resolve() if allowlist_root else (allow_file.parent if allow_file else None)
    findings, stats = scan_paths(
        [path], allow, glob_root, float(entropy_threshold),
        int(opts.get("max_bytes", DEFAULT_MAX_BYTES)),
    )
    return AnalysisReport(
        pack="swe",
        tool=TOOL,
        input=str(path),
        findings=findings,
        metrics={**stats, "findings": len(findings),
                 "allowlist": str(allow_file) if allow is not None and allow_file else None,
                 "allowlist_ignored_globs": list(allow.ignored_globs) if allow else []},
        summary=f"{len(findings)} potential secret(s) in {stats['files_scanned']} file(s); "
        f"{stats['suppressed']} suppressed by allowlist",
    )
