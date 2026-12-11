"""Static code review and the backup/restore cycle."""
from __future__ import annotations

import json
import tarfile
from pathlib import Path

import pytest

from redstrike import backup
from redstrike.config import Config
from redstrike.intel import codereview


# --------------------------------------------------------------------------- #
#  code review
# --------------------------------------------------------------------------- #
@pytest.fixture()
def vuln_repo(tmp_path: Path) -> Path:
    (tmp_path / "app").mkdir()
    (tmp_path / "deploy").mkdir()
    (tmp_path / "app" / "config.py").write_text(
        'import subprocess, hashlib, pickle\n'
        'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
        'DB_PASSWORD = "supersecret123"\n'
        'def run(cmd):\n    return subprocess.run(cmd, shell=True)\n'
        'def h(x):\n    return hashlib.md5(x).hexdigest()\n'
        'def load(d):\n    return pickle.loads(d)\n'
        'def q(cur, uid):\n    cur.execute("SELECT * FROM t WHERE id = " + uid)\n'
    )
    (tmp_path / "app" / "web.js").write_text("el.innerHTML = userInput;\n")
    (tmp_path / "deploy" / "Dockerfile").write_text(
        "FROM python:3.11\nENV DB_PASSWORD=x\nUSER root\n")
    (tmp_path / "deploy" / "main.tf").write_text('cidr_blocks = ["0.0.0.0/0"]\n')
    (tmp_path / "deploy" / "k8s.yaml").write_text("image: nginx:latest\nprivileged: true\n")
    (tmp_path / "requirements.txt").write_text("django==2.1.0\nrequests==2.31.0\n")
    return tmp_path


def test_review_finds_secrets_code_and_iac(vuln_repo: Path):
    result = codereview.review_tree(vuln_repo)
    rules = {finding.rule for finding in result.findings}
    assert {"aws_access_key", "password_literal", "shell_true", "pickle_loads",
            "sql_concat", "weak_hash", "eol_dependency", "docker_root",
            "tf_open_cidr", "k8s_privileged", "k8s_latest_tag"} <= rules


def test_findings_carry_file_and_line(vuln_repo: Path):
    result = codereview.review_tree(vuln_repo)
    aws = next(f for f in result.findings if f.rule == "aws_access_key")
    assert aws.path.endswith("config.py") and aws.line == 2
    assert aws.location.endswith(":2")


def test_secrets_are_redacted_in_output(vuln_repo: Path):
    result = codereview.review_tree(vuln_repo)
    aws = next(f for f in result.findings if f.rule == "aws_access_key")
    assert "AKIAIOSFODNN7EXAMPLE" not in aws.snippet
    assert aws.snippet.startswith("AKIA") and aws.snippet.endswith("MPLE")


def test_documentation_is_scanned_for_secrets_only(tmp_path: Path):
    (tmp_path / "NOTES.md").write_text(
        "Example of a bad pattern: subprocess.run(cmd, shell=True)\n"
        'key = "AKIAIOSFODNN7EXAMPLE"\n')
    result = codereview.review_tree(tmp_path)
    rules = {f.rule for f in result.findings}
    assert "aws_access_key" in rules
    assert "shell_true" not in rules


def test_nosec_and_ignore_file_suppress(vuln_repo: Path):
    (vuln_repo / ".redstrike-ignore").write_text("weak_hash app/config.py\n")
    result = codereview.review_tree(vuln_repo)
    assert not any(f.rule == "weak_hash" for f in result.findings)

    (vuln_repo / "app" / "config.py").write_text(
        "import subprocess\ndef run(c):\n    return subprocess.run(c, shell=True)  # nosec reviewed\n")
    (vuln_repo / ".redstrike-ignore").unlink()
    result = codereview.review_tree(vuln_repo)
    assert not any(f.rule == "shell_true" for f in result.findings)


def test_vendor_directories_are_skipped(tmp_path: Path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "bad.py").write_text("eval(x)\n")
    (tmp_path / "good.py").write_text("print('ok')\n")
    result = codereview.review_tree(tmp_path)
    assert not result.findings
    assert result.files_scanned == 1


def test_missing_path_returns_an_error_not_a_crash(tmp_path: Path):
    result = codereview.review_tree(tmp_path / "nope")
    assert result.errors and "does not exist" in result.errors[0]


def test_binary_files_are_ignored(tmp_path: Path):
    (tmp_path / "image.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 100)
    (tmp_path / "ok.py").write_text("x = 1\n")
    result = codereview.review_tree(tmp_path)
    assert result.files_scanned == 1 and result.files_skipped >= 1


def test_conversion_produces_reportable_findings(vuln_repo: Path):
    result = codereview.review_tree(vuln_repo)
    converted = result.to_findings()
    assert converted
    sample = converted[0]
    assert sample.phase.value == "vulnerability_analysis"
    assert "codereview" in sample.tool
    assert sample.asset == sample.asset and ":" in sample.asset


def test_summary_headline_is_readable(vuln_repo: Path):
    summary = codereview.summarise(codereview.review_tree(vuln_repo))
    assert "issue" in summary["headline"]
    assert summary["counts"]["high"] >= 1


def test_clean_tree_gets_an_honest_headline(tmp_path: Path):
    (tmp_path / "app.py").write_text("def add(a, b):\n    return a + b\n")
    summary = codereview.summarise(codereview.review_tree(tmp_path))
    assert summary["total"] == 0
    assert "confirm the scan covered" in summary["headline"]


# --------------------------------------------------------------------------- #
#  backup
# --------------------------------------------------------------------------- #
@pytest.fixture()
def configured(tmp_path: Path):
    workspace = tmp_path / "workspaces"
    workspace.mkdir()
    engagement = workspace / "acme-20260101-000000"
    engagement.mkdir()
    (engagement / "campaign.json").write_text('{"name": "acme"}', encoding="utf-8")
    (engagement / "audit.log").write_text("campaign_start\n", encoding="utf-8")

    config_file = tmp_path / "redstrike.yaml"
    config_file.write_text(
        "runtime:\n  workspace: " + str(workspace) + "\n"
        "ai:\n  base_url: http://127.0.0.1:11434\n  api_key: sk-secret-value-123\n"
        "scope:\n  authorization_ref: PO-SECRET-1\n", encoding="utf-8")
    config = Config.load(config_file)
    return config, config_file, workspace


def test_backup_contains_manifest_and_environment(configured, tmp_path: Path):
    config, config_file, _ = configured
    result = backup.create(config, tmp_path / "out", config_path=config_file)
    assert result.path.exists()
    with tarfile.open(result.path) as archive:
        names = archive.getnames()
    assert "manifest.json" in names
    assert "python/pip-freeze.txt" in names
    assert "tools/tools.json" in names
    assert "tools/install-tools.sh" in names
    assert any(name.startswith("workspaces/acme") for name in names)
    assert "source/redstrike/cli.py" not in names, "--full is required for source"


def test_full_backup_includes_source(configured, tmp_path: Path):
    config, config_file, _ = configured
    result = backup.create(config, tmp_path / "out", full=True, config_path=config_file)
    with tarfile.open(result.path) as archive:
        names = archive.getnames()
    assert any(name.startswith("source/redstrike/") for name in names)


def test_secrets_are_redacted_by_default(configured, tmp_path: Path):
    config, config_file, _ = configured
    result = backup.create(config, tmp_path / "out", config_path=config_file)
    with tarfile.open(result.path) as archive:
        rendered = json.loads(archive.extractfile("config/config.json").read())
        raw = archive.extractfile("config/redstrike.yaml").read().decode()
    assert rendered["ai"]["api_key"] == backup.REDACTED
    assert rendered["ai"]["base_url"] == "http://127.0.0.1:11434"
    assert "sk-secret-value-123" not in raw
    assert "PO-SECRET-1" not in raw


def test_with_secrets_keeps_them(configured, tmp_path: Path):
    config, config_file, _ = configured
    result = backup.create(config, tmp_path / "out", config_path=config_file,
                           include_secrets=True)
    with tarfile.open(result.path) as archive:
        rendered = json.loads(archive.extractfile("config/config.json").read())
    assert rendered["ai"]["api_key"] == "sk-secret-value-123"


def test_no_workspaces_flag(configured, tmp_path: Path):
    config, config_file, _ = configured
    result = backup.create(config, tmp_path / "out", config_path=config_file,
                           include_workspaces=False)
    with tarfile.open(result.path) as archive:
        assert not any(n.startswith("workspaces/") for n in archive.getnames())


def test_verify_detects_tampering(configured, tmp_path: Path):
    config, config_file, _ = configured
    result = backup.create(config, tmp_path / "out", config_path=config_file)
    assert backup.verify(result.path)["ok"] is True

    tampered = tmp_path / "tampered.tar.gz"
    with tarfile.open(result.path) as source, tarfile.open(tampered, "w:gz") as target:
        for member in source.getmembers():
            if not member.isfile():
                continue
            data = source.extractfile(member).read()
            if member.name == "config/config.json":
                data = data.replace(b"CONFIDENTIAL", b"TAMPERED")
            import io

            info = tarfile.TarInfo(member.name)
            info.size = len(data)
            target.addfile(info, io.BytesIO(data))

    verdict = backup.verify(tampered)
    assert verdict["ok"] is False
    assert "config/config.json" in verdict["corrupt"]


def test_verify_rejects_a_non_backup(tmp_path: Path):
    fake = tmp_path / "fake.tar.gz"
    with tarfile.open(fake, "w:gz") as archive:
        import io

        blob = b"just a file"
        info = tarfile.TarInfo("hello.txt")
        info.size = len(blob)
        archive.addfile(info, io.BytesIO(blob))
    assert backup.verify(fake)["ok"] is False


def test_restore_keeps_existing_files(configured, tmp_path: Path):
    config, config_file, workspace = configured
    result = backup.create(config, tmp_path / "out", config_path=config_file)
    destination = tmp_path / "restore"
    first = backup.restore(result.path, destination)
    assert first["restored"] > 0

    marker = destination / "workspaces" / "acme-20260101-000000" / "audit.log"
    marker.write_text("LOCAL EDIT\n", encoding="utf-8")
    second = backup.restore(result.path, destination)
    assert second["restored"] == 0
    assert marker.read_text() == "LOCAL EDIT\n"

    third = backup.restore(result.path, destination, overwrite=True)
    assert third["restored"] > 0
    assert marker.read_text() != "LOCAL EDIT\n"


def test_restore_blocks_path_traversal(configured, tmp_path: Path):
    config, config_file, _ = configured
    result = backup.create(config, tmp_path / "out", config_path=config_file)
    evil = tmp_path / "evil.tar.gz"
    with tarfile.open(result.path) as source, tarfile.open(evil, "w:gz") as target:
        for member in source.getmembers():
            if not member.isfile():
                continue
            target.addfile(member, source.extractfile(member))
        import io

        blob = b"pwned"
        info = tarfile.TarInfo("../../escaped.txt")
        info.size = len(blob)
        target.addfile(info, io.BytesIO(blob))

    outcome = backup.restore(evil, tmp_path / "safe")
    assert "../../escaped.txt" in outcome["unsafe_members"]
    assert not (tmp_path / "escaped.txt").exists()
    assert not (tmp_path / "safe" / ".." / ".." / "escaped.txt").exists()


def test_tool_install_script_is_replayable(configured, tmp_path: Path):
    config, config_file, _ = configured
    result = backup.create(config, tmp_path / "out", config_path=config_file)
    with tarfile.open(result.path) as archive:
        script = archive.extractfile("tools/install-tools.sh").read().decode()
    assert script.startswith("#!/usr/bin/env bash")
    assert "redstrike doctor" in script


def test_inventory_counts_workspace_bytes(configured):
    config, config_file, workspace = configured
    inventory = backup.collect(config, config_file)
    assert "acme-20260101-000000" in inventory.workspaces
    assert inventory.workspace_bytes > 0


# --------------------------------------------------------------------------- #
#  server deployment assets
# --------------------------------------------------------------------------- #
def test_server_installer_is_syntactically_valid():
    import shutil
    import subprocess

    script = Path(__file__).resolve().parent.parent / "deploy" / "install-server.sh"
    assert script.exists(), "server installer missing"
    bash = shutil.which("bash")
    assert bash
    result = subprocess.run([bash, "-n", str(script)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    text = script.read_text()
    assert "ProtectSystem=strict" in text
    assert "NoNewPrivileges=true" in text
    assert "127.0.0.1" in text, "dashboard must not be exposed by default"


def test_systemd_unit_template_renders_paths(tmp_path: Path):
    script = (Path(__file__).resolve().parent.parent / "deploy" / "install-server.sh").read_text()
    assert "/etc/systemd/system/redstrike-dashboard.service" in script
    assert "WantedBy=multi-user.target" in script
