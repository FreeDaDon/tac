"""Prompt-result cache for read-only agent calls.

Only commands in CACHEABLE_COMMANDS are ever cached: they do not mutate the repo, so a
hit is equivalent to re-running them. The key includes the git tree hash of the working
directory, so any code change invalidates the entry. Mutating commands (plan, implement,
repair, patch, commit) are never cached: replaying their text would not replay their effects.

"Semantic" normalization: whitespace collapse, case-fold of the command, and removal of
volatile tokens (adw ids, timestamps) so equivalent prompts share an entry.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
import subprocess
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

from .data_types import AgentResponse
from .git_ops import GitError, run_git
from .utils import agent_dir, env_flag

CACHEABLE_COMMANDS = {"/classify_issue", "/generate_branch_name", "/review", "/redteam"}
DEFAULT_TTL_S = 7 * 24 * 3600

_VOLATILE = [
    re.compile(r"\b[a-f0-9]{8}\b"),  # adw ids
    re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?"),
]


def normalize_prompt(prompt: str) -> str:
    text = prompt.strip()
    for pattern in _VOLATILE:
        text = pattern.sub("<v>", text)
    return re.sub(r"\s+", " ", text)


def tree_hash(working_dir: str | None) -> str:
    """Hash of the committed tree, the uncommitted diff, and untracked files; '' when not a git repo."""
    if not working_dir:
        return ""
    h = hashlib.sha256()
    try:
        for argv in (["rev-parse", "HEAD^{tree}"], ["diff", "--no-ext-diff", "--no-textconv", "HEAD"]):
            h.update(run_git(*argv, cwd=working_dir, timeout=30, text=False).stdout)
        untracked = run_git("ls-files", "-z", "--others", "--exclude-standard", cwd=working_dir,
                            timeout=30, text=False).stdout.split(b"\0")
    except (OSError, subprocess.SubprocessError, GitError):
        return ""
    for rel in filter(None, untracked):
        h.update(rel)
        try:
            h.update(hashlib.sha256((Path(working_dir) / rel.decode()).read_bytes()).digest())
        except (OSError, UnicodeDecodeError):
            h.update(b"<unreadable>")
    return h.hexdigest()


def _args_digest(args: list[str]) -> str:
    h = hashlib.sha256()
    for arg in args:
        h.update(arg.encode())
        try:
            path = Path(arg)
            if path.is_file():
                h.update(path.read_bytes())
        except (OSError, ValueError):
            pass
    return h.hexdigest()


class PromptCache:
    def __init__(self, path: Path | None = None, ttl_s: int = DEFAULT_TTL_S) -> None:
        self.path = path or agent_dir() / "cache.db"
        self.ttl_s = ttl_s
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, command TEXT, response TEXT,"
                " created REAL, hits INTEGER DEFAULT 0)"
            )

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        """One transaction, and the connection is closed afterwards (sqlite3's own context manager only commits)."""
        with closing(sqlite3.connect(self.path, timeout=10)) as conn, conn:
            yield conn

    @staticmethod
    def enabled_for(slash_command: str) -> bool:
        return env_flag("TAC_CACHE_ENABLED", True) and slash_command in CACHEABLE_COMMANDS

    @staticmethod
    def key(slash_command: str, prompt: str, model: str, working_dir: str | None,
            args: list[str] | None = None, runner: str = "") -> str:
        """Prompts pass inputs by file path, so the key hashes the CONTENT of file args too;
        otherwise two different issues at the same path pattern would share an answer."""
        material = "\x1f".join([runner, slash_command.lower(), model, normalize_prompt(prompt),
                                 tree_hash(working_dir), _args_digest(args or [])])
        return hashlib.sha256(material.encode()).hexdigest()

    def get(self, key: str) -> AgentResponse | None:
        with self._conn() as c:
            row = c.execute("SELECT response, created FROM cache WHERE key = ?", (key,)).fetchone()
            if not row:
                return None
            if time.time() - row[1] > self.ttl_s:
                c.execute("DELETE FROM cache WHERE key = ?", (key,))
                return None
            c.execute("UPDATE cache SET hits = hits + 1 WHERE key = ?", (key,))
        resp = AgentResponse.model_validate_json(row[0])
        resp.cached = True
        resp.usage = type(resp.usage)()  # a hit costs nothing
        return resp

    def put(self, key: str, slash_command: str, response: AgentResponse) -> None:
        if not response.success:
            return
        with self._conn() as c:
            c.execute(
                "INSERT OR REPLACE INTO cache (key, command, response, created, hits) VALUES (?, ?, ?, ?, 0)",
                (key, slash_command, response.model_dump_json(), time.time()),
            )

    def stats(self) -> dict[str, int]:
        with self._conn() as c:
            entries, hits = c.execute("SELECT COUNT(*), COALESCE(SUM(hits), 0) FROM cache").fetchone()
        return {"entries": entries, "hits": hits}
