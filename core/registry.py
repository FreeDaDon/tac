"""Pack/tool registry, input auto-detection, and the `python -m core.registry` CLI."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, NamedTuple, Protocol

import yaml

from core.common import SEVERITY_ORDER, AnalysisReport, Finding
from core.devops import drift, rollback, tfplan
from core.export.jsonout import to_json
from core.export.markdown import render_reports
from core.export.sarif import to_sarif
from core.gcp_sre import logs as sre_logs
from core.gcp_sre import nodetrace, tfgcp
from core.iam import audit, policy, rbac, revoke
from core.loaders import YamlAliasError, load_structured
from core.mcp_gov import injection, manifest
from core.security import sanitize, secret_scan, sql_security
from core.security.secret_scan import SKIP_DIRS
from core.soc import logs, sigma, vuln_triage, zeek


class Analyzer(Protocol):
    def __call__(self, path: Path, **opts: Any) -> AnalysisReport: ...


class UnknownInputError(ValueError):
    pass


Detector = Callable[[Path], str | None]


class Pack(NamedTuple):
    tools: dict[str, Analyzer]
    detect: Detector  # picks the tool for one file, or None when no tool fits


# Extra tools that also run (when no --tool is given) on a file another tool was auto-detected for.
COMPANIONS: dict[tuple[str, str], tuple[tuple[str, Callable[[Path], bool]], ...]] = {
    ("gcp_sre", "sre_logs"): (("node_trace", nodetrace.looks_like_node_trace),),
}
# Tools that consume the same input kind as another (auto-detected) tool.
INPUT_KIND = {"drift": "tfplan", "rollback": "tfplan", "iam_revoke": "iam_audit", "node_trace": "sre_logs"}
AUTH_LOG_NAMES = frozenset({"auth.log", "syslog", "secure", "messages"})
MAX_SNIFF_BYTES = 50_000_000


def _load(path: Path) -> Any:
    """Parsed JSON/YAML content, or None when unparseable/too large."""
    try:
        if path.stat().st_size > MAX_SNIFF_BYTES:
            return None
        text = path.read_text(encoding="utf-8")
        return yaml.safe_load(text) if path.suffix.lower() in {".yml", ".yaml"} else json.loads(text)
    except (OSError, UnicodeDecodeError, ValueError, yaml.YAMLError):
        return None


def _head(path: Path, lines: int = 5) -> str:
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            return "".join(fh.readline() for _ in range(lines))
    except OSError:
        return ""


def _detect_swe(path: Path) -> str | None:
    return "sql_lint" if path.suffix.lower() == ".sql" else "secret_scan"


def _detect_devops(path: Path) -> str | None:
    if path.name.lower().endswith(".tfplan.json"):
        return "tfplan"
    data = _load(path) if path.suffix.lower() == ".json" else None
    if isinstance(data, dict):
        if "resource_changes" in data:
            return "tfplan"
        if "resource_drift" in data:
            return "drift"
    return None


def _detect_soc(path: Path) -> str | None:
    name, suffix = path.name.lower(), path.suffix.lower()
    if "#separator" in _head(path) or (name.startswith("conn") and suffix == ".log"):
        return "zeek"
    if suffix in {".yml", ".yaml"}:
        data = _load(path)
        return "sigma" if isinstance(data, dict) and "detection" in data else None
    if suffix == ".json":
        data = _load(path)
        return "vuln_triage" if isinstance(data, dict) and ("Results" in data or "matches" in data) else None
    if suffix in {".jsonl", ".ndjson"}:
        return "json_events"
    if name in AUTH_LOG_NAMES or suffix == ".log":
        return "auth_log"
    return None


def _detect_iam(path: Path) -> str | None:
    if path.suffix.lower() not in {".json", ".yml", ".yaml"}:
        return None
    data = _load(path)
    if not isinstance(data, dict):
        return None
    if "Statement" in data or "PolicyVersion" in data:
        return "iam_policy"
    if "roles" in data:
        return "rbac"
    if isinstance(data.get("users"), list):
        return "iam_audit"
    return None


def _detect_mcp_gov(path: Path) -> str | None:
    """Manifests go to mcp_manifest (as does YAML with aliases: the manifest loader refuses it, which fails closed);
    every other file except media and lockfiles goes to connector_scan, whatever its extension."""
    if path.suffix.lower() in {".json", ".yml", ".yaml"}:
        try:
            if manifest.looks_like_manifest(load_structured(path)):
                return "mcp_manifest"
        except YamlAliasError:
            return "mcp_manifest"
        except (OSError, UnicodeDecodeError, ValueError, yaml.YAMLError):
            pass
    return None if injection.skip(path) else "connector_scan"


def _detect_gcp_sre(path: Path) -> str | None:
    suffix = path.suffix.lower()
    if suffix == ".json":
        data = _load(path)
        if isinstance(data, dict) and tfgcp.looks_like_terraform_json(data):
            return "gcp_tf"
    if suffix in {".json", ".jsonl", ".ndjson", ".csv", ".log", ".txt"}:
        return "sre_logs" if sre_logs.looks_like_log(path) or nodetrace.looks_like_node_trace(path) else None
    return None


# The one place a pack's tools and detector are registered; its name must also be in core.common.PackName.
PACKS: dict[str, Pack] = {
    "swe": Pack({"secret_scan": secret_scan.analyze_file, "sql_lint": sql_security.analyze_file,
                 "unicode_scan": sanitize.analyze_file}, _detect_swe),
    "devops": Pack({"tfplan": tfplan.analyze_file, "drift": drift.analyze_file, "rollback": rollback.analyze_file},
                   _detect_devops),
    "soc": Pack({"auth_log": logs.analyze_file, "json_events": logs.analyze_file, "zeek": zeek.analyze_file,
                 "sigma": sigma.analyze_file, "vuln_triage": vuln_triage.analyze_file}, _detect_soc),
    "iam": Pack({"iam_policy": policy.analyze_file, "rbac": rbac.analyze_file, "iam_audit": audit.analyze_file,
                 "iam_revoke": revoke.analyze_file}, _detect_iam),
    "mcp_gov": Pack({"mcp_manifest": manifest.analyze_file, "connector_scan": injection.analyze_file}, _detect_mcp_gov),
    "gcp_sre": Pack({"gcp_tf": tfgcp.analyze_file, "sre_logs": sre_logs.analyze_file,
                     "node_trace": nodetrace.analyze_file}, _detect_gcp_sre),
}


def detect_tool(pack: str, path: Path) -> str:
    """Pick the tool for an input by filename and content; raise UnknownInputError if nothing fits."""
    path = Path(path)
    if pack not in PACKS:
        raise ValueError(f"unknown pack {pack!r}; expected one of {sorted(PACKS)}")
    if path.is_dir() and pack != "swe":
        raise UnknownInputError(f"{path} is a directory; use run_pack to analyze every file in it")
    tool = PACKS[pack].detect(path)
    if tool is None:
        raise UnknownInputError(f"cannot detect a {pack} tool for {path}")
    return tool


def iter_input_files(root: Path, include_hidden_and_vendored: bool = False) -> Iterator[Path]:
    """Regular files under `root`, skipping symlinks and anything resolving outside it. Hidden and vendored paths
    (`.x`, `dist/`, `node_modules/`, ...) are skipped too, unless `include_hidden_and_vendored`: then only `.git/` is."""
    real_root = root.resolve()
    for file in sorted(root.rglob("*")):
        rel = file.relative_to(root).parts
        skipped = (".git" in rel) if include_hidden_and_vendored else \
            any(p in SKIP_DIRS or p.startswith(".") for p in rel)
        if skipped or file.is_symlink() or not file.is_file():
            continue
        if file.resolve().is_relative_to(real_root):
            yield file


def _input_error(pack: str, tool: str, path: Path, exc: Exception) -> AnalysisReport:
    return AnalysisReport(
        pack=pack, tool=tool, input=str(path), summary="input could not be analyzed",  # type: ignore[arg-type]
        findings=[Finding(rule_id="INPUT-ERROR", title=f"Could not analyze input: {type(exc).__name__}",
                          severity="high", category="input", resource=str(path), location=str(path),
                          evidence={"error": str(exc)[:500]},
                          recommendation="The file was not analyzed, so it fails closed. Fix the file format.")],
    )


def _companions(pack: str, chosen: str, path: Path, explicit_tool: str | None, opts: dict[str, Any]) -> list[AnalysisReport]:
    if explicit_tool is not None:
        return []
    return [PACKS[pack].tools[name](path, **opts) for name, applies in COMPANIONS.get((pack, chosen), ()) if applies(path)]


def run_pack(pack: str, input_path: Path, tool: str | None = None, **opts: Any) -> list[AnalysisReport]:
    """Run one tool (given or detected) on a file, or every recognizable file of a directory."""
    input_path = Path(input_path)
    if pack not in PACKS:
        raise ValueError(f"unknown pack {pack!r}; expected one of {sorted(PACKS)}")
    if tool is not None and tool not in PACKS[pack].tools:
        raise ValueError(f"unknown tool {tool!r} for pack {pack}; expected one of {sorted(PACKS[pack].tools)}")
    if not input_path.exists():
        raise FileNotFoundError(input_path)

    if not input_path.is_dir() or pack == "swe":
        chosen = tool or detect_tool(pack, input_path)
        try:
            return [PACKS[pack].tools[chosen](input_path, **opts), *_companions(pack, chosen, input_path, tool, opts)]
        except OSError:
            raise  # an unreadable input path is a CLI error (exit 1), not a finding
        except Exception as exc:  # an analyzer crash must not drop the file's findings silently: fail closed
            return [_input_error(pack, chosen, input_path, exc)]

    reports = []
    # Connector intake must see `.mcp.json`, `.claude/`, `dist/` and `node_modules/`: that is where payloads hide.
    for file in iter_input_files(input_path, include_hidden_and_vendored=pack == "mcp_gov"):
        try:
            detected = detect_tool(pack, file)
        except UnknownInputError:
            continue
        if tool is not None and INPUT_KIND.get(tool, tool) != detected:
            continue
        chosen = tool or detected
        try:
            reports.append(PACKS[pack].tools[chosen](file, **opts))
            reports.extend(_companions(pack, chosen, file, tool, opts))
        except Exception as exc:  # one bad file must not abort a directory run
            reports.append(_input_error(pack, chosen, file, exc))
    return reports


def worst_severity(reports: list[AnalysisReport]) -> str:
    return max((r.max_severity for r in reports), key=lambda s: SEVERITY_ORDER[s], default="info")


def _coerce(value: str) -> Any:
    for cast in (int, float):
        try:
            return cast(value)
        except ValueError:
            pass
    return {"true": True, "false": False}.get(value.lower(), value)


def parse_opts(pairs: list[str]) -> dict[str, Any]:
    opts: dict[str, Any] = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or not key:
            raise argparse.ArgumentTypeError(f"--opt expects key=value, got {pair!r}")
        opts[key.replace("-", "_")] = _coerce(value)
    return opts


def render(reports: list[AnalysisReport], fmt: str) -> str:
    if fmt == "json":
        return to_json(reports)
    if fmt == "sarif":
        return json.dumps(to_sarif(reports), indent=2, ensure_ascii=False, default=str)
    return render_reports(reports)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m core.registry", description="Run deterministic domain tools.")
    parser.add_argument("pack", choices=sorted(PACKS))
    parser.add_argument("path", type=Path)
    parser.add_argument("--tool", help="tool name (default: auto-detect)")
    parser.add_argument("--format", choices=["md", "json", "sarif"], default="md")
    parser.add_argument("--out", type=Path, help="write output to FILE instead of stdout")
    parser.add_argument("--fail-on", choices=sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.__getitem__),
                        help="exit 2 if any finding is at or above this severity")
    parser.add_argument("--opt", action="append", default=[], metavar="KEY=VALUE",
                        help="tool option, e.g. --opt events=labeled.jsonl --opt as_of=2025-06-30")
    args = parser.parse_args(argv)

    try:
        reports = run_pack(args.pack, args.path, args.tool, **parse_opts(args.opt))
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    output = render(reports, args.format)
    if args.out:
        args.out.write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output if output.endswith("\n") else output + "\n")
    if args.fail_on and any(r.blocking(args.fail_on) for r in reports):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
