"""Full backup and restore of everything a RedStrike host needs.

An engagement host is not just code. It is the application, the Python environment, the
configuration, the external toolchain, and every workspace with its evidence. Losing any
one of those means losing the engagement.

A backup here is a single ``.tar.gz`` containing:

* ``manifest.json`` — versions, checksums, host, what was included and what was left out
* ``source/`` — the application itself (``--full``), so restore works without git
* ``python/`` — ``pip freeze`` output, for rebuilding an identical environment
* ``config/`` — the configuration, with credentials redacted unless ``--with-secrets``
* ``tools/`` — detected external tools, versions, and a replayable install script
* ``workspaces/`` — campaign data, reports, logs (``--no-workspaces`` to exclude)

Design decisions that matter:

* **Checksums for every member.** A backup you cannot verify is a rumour, so ``verify``
  re-hashes the archive and reports corruption instead of discovering it during a restore.
* **Redaction is the default.** A backup is copied to laptops, object storage and support
  tickets; an API key inside it is a key that has leaked. Opt in with ``--with-secrets``.
* **Restore never overwrites blindly.** Existing files are kept and the new ones land beside
  them, so a restore into a live host cannot destroy the evidence you were recovering.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import shutil
import socket
import tarfile
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from . import __version__
from .config import Config

BACKUP_FORMAT = 1
REDACTED = "<redacted: use --with-secrets to include>"

#: Config keys that hold credentials. Anything matching is replaced before writing.
_SECRET_KEYS = ("password", "token", "api_key", "apikey", "secret", "access_key",
                "private_key", "credentials", "auth")


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _slug(value: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_." else "-" for ch in value).strip("-")


# --------------------------------------------------------------------------- #
#  Inventory
# --------------------------------------------------------------------------- #
@dataclass
class Inventory:
    """What a backup will contain, before anything is written."""

    version: str = __version__
    python: str = ""
    platform: str = ""
    host: str = ""
    package_root: str = ""
    config_path: str = ""
    workspaces: List[str] = field(default_factory=list)
    tools: List[Dict[str, str]] = field(default_factory=list)
    upstream_backends: List[str] = field(default_factory=list)
    source_files: int = 0
    workspace_bytes: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version, "python": self.python, "platform": self.platform,
            "host": self.host, "package_root": self.package_root,
            "config_path": self.config_path, "workspaces": self.workspaces,
            "tools": self.tools, "upstream_backends": self.upstream_backends,
            "source_files": self.source_files, "workspace_bytes": self.workspace_bytes,
        }


def _tool_inventory() -> List[Dict[str, str]]:
    """Which external tools are present, their versions, and how to reinstall them."""
    from .tools.registry import TOOLS

    manager = "apt-get" if shutil.which("apt-get") else (
        "dnf" if shutil.which("dnf") else "brew" if shutil.which("brew") else "")
    rows: List[Dict[str, str]] = []
    for name, spec in sorted(TOOLS.items()):
        binary = shutil.which(spec.binary or name)
        rows.append({
            "name": name,
            "binary": spec.binary or name,
            "category": spec.category,
            "installed": "yes" if binary else "no",
            "path": binary or "",
            "install": f"{manager} install -y {spec.binary or name}" if manager else "",
        })
    return rows


def _upstream_backends() -> List[str]:
    """Tor IP-changer backends the framework is built on, with their commit if vendored."""
    roots = [Path("/opt/torref"), Path.home() / "torref", Path("/usr/local/share/torref")]
    found = []
    for root in roots:
        if root.exists():
            found.append(str(root))
    return found


def collect(config: Config, config_path: Optional[Path] = None,
            include_workspaces: bool = True) -> Inventory:
    """Describe what a backup of this host would contain."""
    from . import __file__ as package_init

    package_root = Path(package_init).resolve().parent
    workspace_root = Path(config.runtime.workspace)

    workspaces: List[str] = []
    workspace_bytes = 0
    if include_workspaces and workspace_root.exists():
        for child in sorted(workspace_root.iterdir()):
            if not child.is_dir():
                continue
            workspaces.append(child.name)
            for path in child.rglob("*"):
                if path.is_file():
                    workspace_bytes += path.stat().st_size

    source_files = 0
    if package_root.exists():
        source_files = sum(1 for p in package_root.rglob("*")
                           if p.is_file() and "__pycache__" not in p.parts)

    return Inventory(
        version=__version__,
        python=platform.python_version(),
        platform=f"{platform.system()} {platform.release()} ({platform.machine()})",
        host=socket.gethostname(),
        package_root=str(package_root.parent),
        config_path=str(config_path or ""),
        workspaces=workspaces,
        tools=_tool_inventory(),
        upstream_backends=_upstream_backends(),
        source_files=source_files,
        workspace_bytes=workspace_bytes,
    )


# --------------------------------------------------------------------------- #
#  Redaction
# --------------------------------------------------------------------------- #
def redact_config(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively replace credential-looking values. Never drops the key itself."""
    def walk(node: Any, key_hint: str = "") -> Any:
        if isinstance(node, dict):
            return {k: walk(v, k) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(item, key_hint) for item in node]
        if isinstance(node, str) and key_hint:
            lowered = key_hint.lower()
            if any(marker in lowered for marker in _SECRET_KEYS) and node and \
                    not lowered.endswith(("_url", "_path", "_file")):
                return REDACTED
        return node

    return walk(payload)


# --------------------------------------------------------------------------- #
#  Creation
# --------------------------------------------------------------------------- #
@dataclass
class BackupResult:
    path: Path
    manifest: Dict[str, Any]

    @property
    def size(self) -> int:
        return self.path.stat().st_size

    def summary(self) -> Dict[str, Any]:
        return {
            "path": str(self.path),
            "size_bytes": self.size,
            "size_human": f"{self.size / 1024 / 1024:.1f} MB",
            "members": len(self.manifest.get("members", [])),
            "workspaces": len(self.manifest.get("inventory", {}).get("workspaces", [])),
            "tools_installed": sum(1 for t in self.manifest.get("inventory", {}).get("tools", [])
                                   if t.get("installed") == "yes"),
            "created": self.manifest.get("created"),
            "full": self.manifest.get("include_source", False),
            "secrets_included": self.manifest.get("include_secrets", False),
        }


def _add_file(archive: tarfile.TarFile, path: Path, arcname: str,
              members: List[Dict[str, Any]]) -> None:
    archive.add(path, arcname=arcname, recursive=False)
    members.append({"name": arcname, "size": path.stat().st_size, "sha256": _sha256(path)})


def _add_tree(archive: tarfile.TarFile, root: Path, arcname: str,
              members: List[Dict[str, Any]],
              exclude: Iterable[str] = (".git", "__pycache__", ".venv", "node_modules",
                                        "*.pyc", "*.egg-info")) -> int:
    """Add a directory tree, skipping noise. Returns the number of files added."""
    import fnmatch

    count = 0
    for path in sorted(root.rglob("*")):
        if any(fnmatch.fnmatch(part, pattern) for part in path.parts for pattern in exclude):
            continue
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if path.stat().st_size > 512 * 1024 * 1024:      # skip absurdly large artefacts
            continue
        _add_file(archive, path, f"{arcname}/{relative}", members)
        count += 1
    return count


def create(config: Config, output: Optional[Path] = None, *,
           full: bool = False, include_workspaces: bool = True,
           include_secrets: bool = False, config_path: Optional[Path] = None,
           compress: bool = True) -> BackupResult:
    """Write a complete backup archive and return it with its manifest."""
    inventory = collect(config, config_path, include_workspaces)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    name = f"redstrike-backup-{_slug(inventory.host)}-{stamp}.tar{'.gz' if compress else ''}"
    output = Path(output) if output else Path.cwd() / name
    if output.is_dir():
        output = output / name
    output.parent.mkdir(parents=True, exist_ok=True)

    members: List[Dict[str, Any]] = []
    mode = "w:gz" if compress else "w"

    with tarfile.open(output, mode) as archive, tempfile.TemporaryDirectory() as temp:
        temp_root = Path(temp)

        # --- application source ------------------------------------------------- #
        if full:
            count = _add_tree(archive, Path(inventory.package_root), "source", members)
            inventory.source_files = count

        # --- python environment ------------------------------------------------ #
        frozen = temp_root / "pip-freeze.txt"
        pip = shutil.which("pip") or ""
        venv_pip = Path(inventory.package_root) / ".venv" / "bin" / "pip"
        if venv_pip.exists():
            pip = str(venv_pip)
        if pip:
            import subprocess

            try:
                result = subprocess.run([pip, "freeze"], capture_output=True, text=True,
                                        timeout=60)
                frozen.write_text(result.stdout or "# pip freeze returned nothing\n",
                                  encoding="utf-8")
            except Exception as exc:                    # never fail a backup over this
                frozen.write_text(f"# pip freeze failed: {exc}\n", encoding="utf-8")
        else:
            frozen.write_text("# pip not found on PATH\n", encoding="utf-8")
        _add_file(archive, frozen, "python/pip-freeze.txt", members)

        # --- configuration ------------------------------------------------------ #
        source_config = Path(config_path) if config_path else None
        payload = config.to_dict() if hasattr(config, "to_dict") else {}
        if not include_secrets:
            payload = redact_config(payload)
        rendered = temp_root / "config.json"
        rendered.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        _add_file(archive, rendered, "config/config.json", members)
        if source_config and source_config.exists():
            text = source_config.read_text(encoding="utf-8", errors="ignore")
            if not include_secrets:
                for marker in _SECRET_KEYS:
                    text = _redact_lines(text, marker)
            copy = temp_root / "config.yaml"
            copy.write_text(text, encoding="utf-8")
            _add_file(archive, copy, "config/redstrike.yaml", members)

        # --- toolchain ---------------------------------------------------------- #
        tools_json = temp_root / "tools.json"
        tools_json.write_text(json.dumps(inventory.tools, indent=2), encoding="utf-8")
        _add_file(archive, tools_json, "tools/tools.json", members)

        script = temp_root / "install-tools.sh"
        script.write_text(_tool_install_script(inventory.tools), encoding="utf-8")
        _add_file(archive, script, "tools/install-tools.sh", members)

        # --- workspaces --------------------------------------------------------- #
        workspace_root = Path(config.runtime.workspace)
        if include_workspaces and workspace_root.exists():
            _add_tree(archive, workspace_root, "workspaces", members)

        # --- manifest ----------------------------------------------------------- #
        manifest: Dict[str, Any] = {
            "format": BACKUP_FORMAT,
            "tool": f"redstrike {__version__}",
            "created": utcnow(),
            "host": inventory.host,
            "python": inventory.python,
            "platform": inventory.platform,
            "include_source": full,
            "include_workspaces": include_workspaces,
            "include_secrets": include_secrets,
            "inventory": inventory.to_dict(),
            "members": members,
            "restore_hint": "redstrike backup restore <archive> --to <dir>",
        }
        blob = json.dumps(manifest, indent=2).encode()
        info = tarfile.TarInfo("manifest.json")
        info.size = len(blob)
        info.mtime = int(datetime.now(timezone.utc).timestamp())
        archive.addfile(info, io.BytesIO(blob))

    return BackupResult(path=output, manifest=manifest)


def _redact_lines(text: str, marker: str) -> str:
    out = []
    for line in text.splitlines():
        lowered = line.lower()
        if marker in lowered and ":" in line and not line.lstrip().startswith("#"):
            key, _, _value = line.partition(":")
            out.append(f"{key}: {REDACTED}")
        else:
            out.append(line)
    return "\n".join(out) + "\n"


def _tool_install_script(tools: List[Dict[str, str]]) -> str:
    """Replayable install script so the same toolchain can be rebuilt on another host."""
    missing = [tool for tool in tools if tool["installed"] == "no" and tool["install"]]
    present = [tool for tool in tools if tool["installed"] == "yes"]
    lines = [
        "#!/usr/bin/env bash",
        "# Rebuild the external toolchain recorded by this RedStrike backup.",
        "# Run on the target host, then re-run: redstrike doctor",
        "set -uo pipefail",
        "",
        f"# recorded: {utcnow()}",
        f"# tools present on the source host: {len(present)}",
        f"# tools missing there (listed for completeness): {len(missing)}",
        "",
        'say() { printf "\\033[1;36m==>\\033[0m %s\\n" "$*"; }',
        "",
    ]
    if not present:
        lines.append('say "the source host had no external tools installed; nothing to replay"')
        lines.append("exit 0")
    else:
        for tool in present:
            install = tool["install"] or f"# install {tool['binary']} with your package manager"
            lines.append(f'say "installing {tool["name"]}"')
            lines.append(install + " || true")
    lines += ["", 'say "done — verify with: redstrike doctor"', ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
#  Inspection and verification
# --------------------------------------------------------------------------- #
def _open(archive_path: Path) -> tarfile.TarFile:
    """Open a backup; refuse anything that is not a regular tar archive."""
    if not Path(archive_path).exists():
        raise FileNotFoundError(f"{archive_path} not found")
    archive = tarfile.open(archive_path, "r:*")
    names = archive.getnames()
    if "manifest.json" not in names:
        archive.close()
        raise ValueError("not a RedStrike backup: manifest.json is missing")
    return archive


def manifest_of(archive_path: Path) -> Dict[str, Any]:
    with _open(archive_path) as archive:
        handle = archive.extractfile("manifest.json")
        return json.loads(handle.read().decode())


def list_contents(archive_path: Path) -> Dict[str, Any]:
    """Human-scale summary of an archive without extracting it."""
    manifest = manifest_of(archive_path)
    groups: Dict[str, int] = {}
    sizes: Dict[str, int] = {}
    for member in manifest.get("members", []):
        top = member["name"].split("/")[0]
        groups[top] = groups.get(top, 0) + 1
        sizes[top] = sizes.get(top, 0) + member.get("size", 0)
    return {
        "manifest": manifest,
        "groups": {key: {"files": groups[key], "bytes": sizes[key]} for key in sorted(groups)},
    }


def verify(archive_path: Path) -> Dict[str, Any]:
    """Re-hash every member and report any that changed. Never raises on corruption."""
    try:
        manifest = manifest_of(archive_path)
    except Exception as exc:
        return {"ok": False, "error": str(exc), "checked": 0, "corrupt": []}

    corrupt: List[str] = []
    missing: List[str] = []
    checked = 0
    try:
        with _open(archive_path) as archive:
            names = set(archive.getnames())
            for member in manifest.get("members", []):
                name = member["name"]
                if name not in names:
                    missing.append(name)
                    continue
                handle = archive.extractfile(name)
                if handle is None:
                    missing.append(name)
                    continue
                digest = hashlib.sha256()
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(chunk)
                checked += 1
                if digest.hexdigest() != member["sha256"]:
                    corrupt.append(name)
    except Exception as exc:
        return {"ok": False, "error": str(exc), "checked": checked, "corrupt": corrupt}

    return {
        "ok": not corrupt and not missing,
        "checked": checked,
        "corrupt": corrupt,
        "missing": missing,
        "created": manifest.get("created"),
        "host": manifest.get("host"),
    }


# --------------------------------------------------------------------------- #
#  Restore
# --------------------------------------------------------------------------- #
def restore(archive_path: Path, destination: Path, *, overwrite: bool = False,
            only: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    """Extract into *destination*, keeping existing files unless ``overwrite``.

    Extraction is guarded against path traversal: a member that would escape the
    destination is skipped and reported.
    """
    destination = Path(destination).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    prefix_filter = tuple(only) if only else None
    restored: List[str] = []
    skipped: List[str] = []
    unsafe: List[str] = []

    with _open(archive_path) as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            if member.name == "manifest.json":
                continue
            target = (destination / member.name).resolve()
            if not str(target).startswith(str(destination)):
                unsafe.append(member.name)
                continue
            if prefix_filter and not member.name.startswith(prefix_filter):
                continue
            if target.exists() and not overwrite:
                skipped.append(member.name)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            source = archive.extractfile(member)
            if source is None:
                continue
            with target.open("wb") as handle:
                shutil.copyfileobj(source, handle)
            try:
                os.chmod(target, member.mode & 0o755 or 0o644)
            except OSError:
                pass
            restored.append(member.name)

    return {
        "destination": str(destination),
        "restored": len(restored),
        "skipped_existing": len(skipped),
        "unsafe_members": unsafe,
        "files": restored[:200],
        "next_steps": [
            "review the restored config before starting anything",
            "pip install -r python/pip-freeze.txt inside a fresh virtualenv",
            "bash tools/install-tools.sh to rebuild the external toolchain",
            "redstrike doctor to confirm",
        ],
    }
