import time
from pathlib import Path

from core.security.sanitize import snippet
from core.security.secret_scan import (
    analyze_file,
    fingerprint,
    parse_allowlist,
    redact,
    redact_secrets,
    scan_text,
    shannon_entropy,
)

# Built by concatenation so this test file never contains a literal token.
FAKE_GH = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
FAKE_ANT = "sk-" + "ant-" + "api03-Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2"
FAKE_OAI = "sk-" + "proj-" + "Ab12Cd34Ef56Gh78Ij90Kl12"
FAKE_SLACK = "xo" + "xb-" + "1234567890-abcdefghij"
FAKE_AWS = "AKIA" + "FAKEFAKEFAKE1234"
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----"


def rules(text: str) -> list[str]:
    return [m.rule_id for m in scan_text(text)]


def test_provider_patterns():
    assert rules(f"key = '{FAKE_AWS}'") == ["SECRET-AWS-ACCESS-KEY"]
    assert rules(f"GH={FAKE_GH}") == ["SECRET-GITHUB-TOKEN"]
    assert rules(f"x {FAKE_ANT}") == ["SECRET-ANTHROPIC-KEY"]
    assert rules(f"x {FAKE_OAI}") == ["SECRET-OPENAI-KEY"]
    assert rules(f"x {FAKE_SLACK}") == ["SECRET-SLACK-TOKEN"]
    assert rules(PEM) == ["SECRET-PRIVATE-KEY"]


def test_generic_entropy_rule():
    assert rules('db_password = "' + "q8Zr7Lk2" + 'Vw9Xp4Tn6Yb3"') == ["SECRET-GENERIC-HIGH-ENTROPY"]
    assert rules('api_key = "aaaaaaaaaaaaaaaaaaaa"') == []          # low entropy
    assert rules('TOKEN_KEY = "tac-dashboard-token"') == []         # identifier, single char class
    assert rules('api_key = "your_api_key_placeholder_1"') == []    # placeholder
    # provider match is not double-reported by the generic rule
    assert rules(f'aws_access_key = "{FAKE_AWS}"') == ["SECRET-AWS-ACCESS-KEY"]


def test_entropy_redact_fingerprint():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert round(shannon_entropy("abcd"), 3) == 2.0
    assert redact(FAKE_AWS) == "AKIA…(20 chars)"
    assert len(fingerprint(FAKE_AWS)) == 16


def test_allowlist_parsing():
    allow = parse_allowlist("# comment\ncore/fixtures/**\nfingerprint:ABCDEF0123456789  # trailing\n\n")
    assert allow.path_globs == ("core/fixtures/**",)
    assert allow.allows("core/fixtures/swe/x.py", "zzz")
    assert allow.allows("src/x.py", "abcdef0123456789")
    assert not allow.allows("src/x.py", "zzz")


def test_sample_repo_detects_planted_secrets_without_allowlist(fixtures):
    report = analyze_file(fixtures / "swe" / "sample_repo", use_allowlist=False)
    assert report.pack == "swe" and report.tool == "secret_scan"
    found = {(f.rule_id, f.location) for f in report.findings}
    assert found == {("SECRET-AWS-ACCESS-KEY", "src/config.py:4"),
                     ("SECRET-GENERIC-HIGH-ENTROPY", "src/client.py:2"),
                     ("SECRET-AWS-ACCESS-KEY", "logo.bin:1")}  # binaries are scanned: a null byte is no hiding place
    assert report.metrics["files_skipped"] == 0
    for f in report.findings:
        dumped = f.model_dump_json()
        assert "FAKEFAKEFAKE1234" not in dumped and "Vw9Xp4Tn6Yb3" not in dumped
    aws = next(f for f in report.findings if f.rule_id == "SECRET-AWS-ACCESS-KEY")
    assert aws.evidence["redacted"] == "AKIA…(20 chars)" and aws.evidence["length"] == 20


def test_repo_allowlist_suppresses_fixtures(fixtures):
    report = analyze_file(fixtures / "swe" / "sample_repo", allowlist=fixtures.parent.parent / ".secretsallow")
    assert report.findings == []
    assert report.metrics["suppressed"] == report.metrics["suppressed_by_fingerprint"] == 3
    assert report.metrics["allowlist"].endswith(".secretsallow")


def test_skip_dirs_and_fingerprint_allowlist(tmp_path: Path):
    for rel in (".git/config", "node_modules/p/i.js", ".venv/x.py", "trees/wt/a.py", "agent/runs/r1/o.txt",
                "dist/b.js", ".mypy_cache/c.json"):
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"k = '{FAKE_AWS}'\n")
    (tmp_path / "agent" / "keep.py").write_text(f"k = '{FAKE_AWS}'\n")
    (tmp_path / "clean.py").write_text("print('hi')\n")
    report = analyze_file(tmp_path, use_allowlist=False)
    assert [f.location for f in report.findings] == ["agent/keep.py:1"]

    (tmp_path / ".secretsallow").write_text(f"fingerprint:{fingerprint(FAKE_AWS)}\n")
    report = analyze_file(tmp_path)
    assert report.findings == [] and report.metrics["suppressed"] == 1


def test_clean_directory(tmp_path: Path):
    (tmp_path / "a.py").write_text("import os\nTOKEN = os.environ['TOKEN']\n")
    assert analyze_file(tmp_path, use_allowlist=False).findings == []


def test_generic_rule_is_linear_on_a_hostile_one_megabyte_line(tmp_path: Path):
    for name, line in (("dash.txt", "a-" * 500_000), ("kw.txt", "secret-" * 150_000),
                       ("assign.txt", "token_x='" * 110_000)):
        (tmp_path / name).write_text(line + "\n")
    started = time.perf_counter()
    report = analyze_file(tmp_path, use_allowlist=False, max_bytes=2_000_000)
    assert time.perf_counter() - started < 2
    assert report.metrics["files_scanned"] == 3


def test_redaction_catches_unquoted_assignments():
    value = "Zx8k" + "Q2mV9pL4wR7t"
    for text in (f"PASSWORD={value}", f"export DB_PASSWORD={value}", f"api_key: {value}"):
        assert value not in redact_secrets(text) and "[REDACTED:GENERIC]" in redact_secrets(text)
        assert value not in snippet(text)
    assert redact_secrets("TOKEN_KEY=tac-dashboard-token") == "TOKEN_KEY=tac-dashboard-token"
    assert redact_secrets("password=changeme-please-123") == "password=changeme-please-123"
    assert redact_secrets("color=Zx8kQ2mV9pL4wR7t") == "color=Zx8kQ2mV9pL4wR7t"


def test_symlinked_files_outside_the_root_are_not_read(tmp_path: Path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "creds.py").write_text(f"k = '{FAKE_AWS}'\n")
    root = tmp_path / "root"
    root.mkdir()
    (root / "link.py").symlink_to(outside / "creds.py")
    (root / "linkdir").symlink_to(outside, target_is_directory=True)
    report = analyze_file(root, use_allowlist=False)
    assert report.findings == [] and report.metrics["files_scanned"] == 0


def test_allowlist_is_only_read_at_the_scan_root(tmp_path: Path):
    inner = tmp_path / "inner"
    inner.mkdir()
    (inner / "a.py").write_text(f"k = '{FAKE_AWS}'\n")
    (tmp_path / ".secretsallow").write_text("inner/*\n")
    report = analyze_file(inner)
    assert [f.rule_id for f in report.findings] == ["SECRET-AWS-ACCESS-KEY"]
    assert report.metrics["allowlist"] is None

    trusted = analyze_file(inner, allowlist=tmp_path / ".secretsallow")
    assert trusted.findings == [] and trusted.metrics["suppressed_by_glob"] == 1


def test_wildcard_only_globs_are_ignored_and_suppression_is_counted(tmp_path: Path):
    (tmp_path / "a.py").write_text(f"k = '{FAKE_AWS}'\n")
    (tmp_path / ".secretsallow").write_text("*\n**/*\n")
    report = analyze_file(tmp_path)
    assert [f.rule_id for f in report.findings] == ["SECRET-AWS-ACCESS-KEY"]
    assert report.metrics["allowlist_ignored_globs"] == ["*", "**/*"]

    (tmp_path / ".secretsallow").write_text(f"fingerprint:{fingerprint(FAKE_AWS)}\n")
    report = analyze_file(tmp_path)
    assert report.findings == []
    assert (report.metrics["suppressed_by_fingerprint"], report.metrics["suppressed_by_glob"]) == (1, 0)


ENV_SECRET = "Xk9pQ2mZ" + "r7Lw4vB8nT3sQ1aZ"


def test_unquoted_env_style_secrets_are_high(tmp_path: Path):
    for line in (f"API_KEY={ENV_SECRET}", f"export STRIPE_KEY=sk_live_{ENV_SECRET}", f"db_password: {ENV_SECRET}",
                 f"GH_PAT={ENV_SECRET}", f"token = '{ENV_SECRET}'"):
        assert [(m.rule_id, m.severity) for m in scan_text(line)] == [("SECRET-GENERIC-HIGH-ENTROPY", "high")], line
    (tmp_path / "prod.env").write_text(f"API_KEY={ENV_SECRET}\n")
    assert analyze_file(tmp_path, use_allowlist=False).max_severity == "high"


def test_unquoted_placeholders_and_references_are_not_secrets():
    for line in ("API_KEY=changeme", "API_KEY=xxx", "API_KEY=${API_KEY}", "API_KEY=<your-key>", "API_KEY=",
                 'API_KEY=os.getenv("API_KEY")', 'token = os.environ["GH_TOKEN"]', "password = settings.DB_PASSWORD",
                 "secret_key = get_secret_key_from_vault_123", "export GITHUB_TOKEN=$(gh auth token)",
                 "token_url: https://oauth2.example.com/token", "API_KEY=your-api-key-here-123",
                 "PRIMARY_KEY=ORDER_ID_COLUMN_NAME", "password: '{{ vault_pw }}'"):
        assert scan_text(line) == [], line


def test_env_sample_stays_clean():
    repo = Path(__file__).resolve().parents[2]
    assert analyze_file(repo / ".env.sample", use_allowlist=False).findings == []


def test_binary_and_oversized_files_are_not_silently_skipped(tmp_path: Path):
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01" + FAKE_AWS.encode())
    (tmp_path / "big.txt").write_text("x" * 2000)
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "node_modules" / "pkg" / "a.js").write_text(f"k = '{FAKE_AWS}'\n")
    report = analyze_file(tmp_path, use_allowlist=False, max_bytes=1000)
    assert {(f.rule_id, f.severity, f.location) for f in report.findings} == {
        ("SECRET-AWS-ACCESS-KEY", "critical", "blob.bin:1"), ("SECRET-SCAN-SKIPPED", "medium", "big.txt")}
    assert report.metrics["dirs_skipped"] == ["node_modules"]  # pruned for speed, listed rather than reported
    (tmp_path / ".secretsallow").write_text("big.txt\n")
    assert [f.rule_id for f in analyze_file(tmp_path, max_bytes=1000).findings] == ["SECRET-AWS-ACCESS-KEY"]


def test_repo_allowlist_pins_fixture_values_not_paths(tmp_path: Path):
    repo = Path(__file__).resolve().parents[2]
    allow = parse_allowlist((repo / ".secretsallow").read_text())
    assert allow.path_globs == () and allow.fingerprints
    worktree = tmp_path / "wt"
    (worktree / "core" / "fixtures" / "newpack").mkdir(parents=True)
    (worktree / "core" / "fixtures" / "newpack" / "settings.py").write_text(f'GH="{FAKE_GH}"\n')
    report = analyze_file(worktree, allowlist=repo / ".secretsallow", allowlist_root=worktree)
    assert [f.rule_id for f in report.findings] == ["SECRET-GITHUB-TOKEN"]
