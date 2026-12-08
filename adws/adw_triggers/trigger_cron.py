#!/usr/bin/env -S uv run
"""Polling trigger: open issues labeled `tac:sdlc` / `tac:plan` / `tac:zte`.

A trigger label counts only if whoever most recently applied it (from the issue's events) AND the
issue author are both in TAC_TRIGGER_ALLOWED_USERS, so a triager who can label but is not allowlisted
cannot start a run. Among the trusted labels, zte > sdlc > plan. The run is pinned to the title+body
seen at poll time (see trigger_webhook). Each issue is launched once (tracked in
agent/runs/_triggers/cron_seen.json), asynchronously.

Usage: uv run adws/adw_triggers/trigger_cron.py [--interval 60] [--once]
"""

from __future__ import annotations

import argparse
import json
import time

from adws.adw_modules import github
from adws.adw_modules.utils import runs_dir
from adws.adw_triggers.launcher import launch
from adws.adw_triggers.trigger_webhook import WORKFLOW_FOR_LABEL, decide


def _seen_path():
    path = runs_dir() / "_triggers" / "cron_seen.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def poll_once() -> list[str]:
    seen_path = _seen_path()
    seen = set(json.loads(seen_path.read_text())) if seen_path.exists() else set()
    issues = json.loads(github.gh("issue", "list", "-R", github.repo_path(), "--state", "open", "--limit", "50",
                                  "--json", "number,title,body,labels,author"))
    launched = []
    for issue in issues:
        number = str(issue["number"])
        if number in seen:
            continue
        labels = [lbl.get("name", "") for lbl in issue.get("labels", [])]
        decision = None
        for label in (lbl for lbl in WORKFLOW_FOR_LABEL if lbl in labels):
            payload = {"action": "labeled", "label": {"name": label},
                       "sender": {"login": github.label_actor(number, label)},
                       "issue": {"number": issue["number"], "labels": issue.get("labels", []),
                                 "user": {"login": (issue.get("author") or {}).get("login", "")}}}
            decision = decide("issues", payload)
            if decision:
                break
        if not decision:
            continue
        try:
            launch(decision[0], issue=number, model_set=decision[1],
                   issue_sha256=github.issue_digest(issue.get("title") or "", issue.get("body")))
        except RuntimeError:
            continue  # concurrency limit or a run for this issue is active: try again next poll
        seen.add(number)
        launched.append(number)
    seen_path.write_text(json.dumps(sorted(seen)))
    return launched


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--interval", type=int, default=60)
    p.add_argument("--once", action="store_true")
    a = p.parse_args()
    while True:
        print(f"launched: {poll_once()}")
        if a.once:
            return
        time.sleep(a.interval)


if __name__ == "__main__":
    main()
