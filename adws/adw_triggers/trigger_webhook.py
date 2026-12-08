#!/usr/bin/env -S uv run
"""GitHub webhook trigger (PITER: the T). Hardened vs tac-7:

- X-Hub-Signature-256 HMAC verification (GITHUB_WEBHOOK_SECRET required; fails closed); Content-Length
  is required and capped before the body is read
- binds 127.0.0.1 by default (expose via a tunnel you control)
- TAC_TRIGGER_ALLOWED_USERS must contain BOTH the issue author and whoever acted (the labeler or the
  commenter), so an outsider's issue never runs because a maintainer touched it, and a non-allowlisted
  triager cannot start a run on an allowlisted user's issue
- the workflow comes only from what the allowlisted actor did: a `labeled` event uses the label just
  added (a `tac:zte` label someone added earlier never upgrades a later `tac:sdlc`); a comment uses its
  `/adw` command, and `/adw zte` additionally needs the `tac:zte` label (an extra lock, never a source)
- the launched run is pinned to the issue title+body in the signed payload (sha256); if the issue is
  edited before the run fetches it, the run refuses to start
- replay: each signed body is processed once (digest kept for 2x MAX_EVENT_AGE_S), and events whose
  own timestamp is older than MAX_EVENT_AGE_S are ignored; the delivery id header is not signed, so it
  is not trusted for dedup
- the launcher allows one active run per issue

Comment commands:  /adw sdlc [heavy]   /adw plan   /adw zte
Labels:            tac:sdlc  tac:plan  tac:zte  tac:heavy

Usage: uv run adws/adw_triggers/trigger_webhook.py   (env PORT, default 8001)
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import re
import time
from datetime import datetime

import uvicorn
from fastapi import FastAPI, HTTPException, Request

from adws.adw_modules.github import BOT_MARKER, issue_digest
from adws.adw_modules.utils import runs_dir
from adws.adw_triggers.launcher import launch

MAX_BODY = 1_000_000
COMMAND_RE = re.compile(r"^/adw\s+(sdlc|plan|zte)(\s+heavy)?\s*$", re.MULTILINE)
WORKFLOW_FOR = {"sdlc": "adw_sdlc_iso", "plan": "adw_plan_iso", "zte": "adw_sdlc_zte_iso"}
WORKFLOW_FOR_LABEL = {"tac:zte": "adw_sdlc_zte_iso", "tac:sdlc": "adw_sdlc_iso", "tac:plan": "adw_plan_iso"}
MAX_EVENT_AGE_S = 900


def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    if not secret or not header or not header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header)


def allowed_users() -> set[str]:
    return {u.strip().lower() for u in os.getenv("TAC_TRIGGER_ALLOWED_USERS", "").split(",") if u.strip()}


def _login(user: dict | None) -> str:
    return ((user or {}).get("login") or "").lower()


def decide(event: str, payload: dict) -> tuple[str, str] | None:
    """Return (workflow, model_set) or None. Pure function: easy to test."""
    issue = payload.get("issue") or {}
    labels = {lbl.get("name", "") for lbl in issue.get("labels", [])}
    model_set = "heavy" if "tac:heavy" in labels else "base"
    allowed = allowed_users()
    if _login(issue.get("user")) not in allowed:
        return None
    if event == "issue_comment" and payload.get("action") == "created":
        comment = payload.get("comment") or {}
        body = comment.get("body") or ""
        if BOT_MARKER in body or _login(comment.get("user")) not in allowed:
            return None
        m = COMMAND_RE.search(body)
        if not m:
            return None
        kind = m.group(1)
        if kind == "zte" and "tac:zte" not in labels:
            return None
        return WORKFLOW_FOR[kind], "heavy" if m.group(2) else model_set
    if event == "issues" and _login(payload.get("sender")) in allowed:
        if payload.get("action") == "labeled":
            workflow = WORKFLOW_FOR_LABEL.get((payload.get("label") or {}).get("name") or "")
            return (workflow, model_set) if workflow else None
        if payload.get("action") == "opened":  # every label on a new issue was set by its (allowlisted) opener
            return next(((wf, model_set) for label, wf in WORKFLOW_FOR_LABEL.items() if label in labels), None)
    return None


def event_time(event: str, payload: dict) -> float | None:
    """When the triggering action happened, from the signed payload; None if absent or unparseable."""
    if event == "issue_comment":
        stamp = (payload.get("comment") or {}).get("created_at")
    else:
        stamp = (payload.get("issue") or {}).get("updated_at")
    try:
        return datetime.fromisoformat(stamp).timestamp() if isinstance(stamp, str) else None
    except ValueError:
        return None


def is_fresh(event: str, payload: dict) -> bool:
    happened = event_time(event, payload)
    return happened is not None and abs(time.time() - happened) <= MAX_EVENT_AGE_S


def first_delivery(body: bytes) -> bool:
    """Record a signed body's digest; False when it was already processed (GitHub redelivery or a replay
    under a new, unsigned delivery id). Digests expire after 2x MAX_EVENT_AGE_S, by which time is_fresh
    rejects the event anyway."""
    digest = hashlib.sha256(body).hexdigest()
    now = time.time()
    path = runs_dir() / "_triggers" / "seen_events.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        fh.seek(0)
        try:
            seen = json.loads(fh.read() or "{}")
        except json.JSONDecodeError:
            seen = {}
        if not isinstance(seen, dict):
            seen = {}
        if digest in seen:
            return False
        seen = {d: t for d, t in seen.items() if isinstance(t, (int, float)) and now - t <= 2 * MAX_EVENT_AGE_S}
        seen[digest] = now
        fh.seek(0)
        fh.truncate()
        fh.write(json.dumps(seen))
    return True


async def read_capped_body(request: Request) -> bytes:
    """Reject a missing or oversize Content-Length before reading, and never buffer past MAX_BODY."""
    length = request.headers.get("content-length", "")
    if not length.isdigit():
        raise HTTPException(411, "content-length required")
    if int(length) > MAX_BODY:
        raise HTTPException(413, "payload too large")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            raise HTTPException(413, "payload too large")
    return bytes(body)


def create_app() -> FastAPI:
    app = FastAPI(title="TAC webhook trigger", docs_url=None, redoc_url=None)

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "signature_required": True, "allowed_users": len(allowed_users())}

    @app.post("/gh-webhook")
    async def webhook(request: Request) -> dict:
        body = await read_capped_body(request)
        secret = os.getenv("GITHUB_WEBHOOK_SECRET", "")
        if not verify_signature(secret, body, request.headers.get("X-Hub-Signature-256")):
            raise HTTPException(401, "invalid signature")
        event = request.headers.get("X-GitHub-Event", "")
        payload = json.loads(body or b"{}")
        decision = decide(event, payload)
        if not decision:
            return {"status": "ignored"}
        if not is_fresh(event, payload):
            return {"status": "ignored", "reason": "event timestamp missing or too old"}
        if not first_delivery(body):
            return {"status": "ignored", "reason": "duplicate event"}
        workflow, model_set = decision
        issue = payload.get("issue") or {}
        try:
            proc = launch(workflow, issue=str(issue.get("number", "")), model_set=model_set,
                          issue_sha256=issue_digest(issue.get("title") or "", issue.get("body")))
        except (ValueError, RuntimeError) as exc:
            return {"status": "rejected", "reason": str(exc)}
        return {"status": "launched", "workflow": workflow, "pid": proc.pid}

    return app


def main() -> None:
    if not os.getenv("GITHUB_WEBHOOK_SECRET"):
        raise SystemExit("GITHUB_WEBHOOK_SECRET is required")
    uvicorn.run(create_app(), host=os.getenv("TAC_WEBHOOK_HOST", "127.0.0.1"), port=int(os.getenv("PORT", "8001")))


if __name__ == "__main__":
    main()
