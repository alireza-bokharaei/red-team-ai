"""Tor subsystem: control-protocol parsing, torrc generation, rotation logic."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from redstrike.config import TorConfig
from redstrike.errors import TorError
from redstrike.tor.controller import Circuit, TorController
from redstrike.tor.manager import TorManager, TorStatus
from redstrike.tor.rotator import IPRecord, IPRotator


# --------------------------------------------------------------------------- #
#  controller parsing (no socket needed)
# --------------------------------------------------------------------------- #
def test_parse_auth_methods():
    reply = "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE,HASHEDPASSWORD\r\n250-VERSION Tor=\"0.4.8\"\r\n250 OK"
    assert TorController._parse_methods(reply) == ["COOKIE", "HASHEDPASSWORD"]


def test_parse_cookiefile():
    reply = '250-AUTH METHODS=COOKIE COOKIEFILE="/run/tor/control.authcookie"'
    assert TorController._cookie_from_protocolinfo(reply) == "/run/tor/control.authcookie"


def test_circuit_exit_node_and_status():
    circuit = Circuit(circuit_id="7", status="BUILT", path=["$A", "$B", "$C"])
    assert circuit.is_built
    assert circuit.exit_node == "$C"
    assert not Circuit(circuit_id="8", status="LAUNCHED", path=["$A"]).is_built


def test_hash_password_roundtrip():
    hashed = TorController.hash_password("s3cret")
    assert hashed.startswith("16:")
    assert TorController().verify_password(hashed, "s3cret")
    assert not TorController().verify_password(hashed, "wrong")


def test_controller_requires_open_connection():
    controller = TorController()
    with pytest.raises(TorError):
        controller.bootstrap_phase()


# --------------------------------------------------------------------------- #
#  manager
# --------------------------------------------------------------------------- #
def test_torrc_contains_required_directives(tmp_path: Path):
    config = TorConfig(socks_port=9050, control_port=9051, rotate_every=15)
    manager = TorManager(config, data_dir=tmp_path)
    rc = manager.torrc()
    assert "SocksPort 127.0.0.1:9050" in rc
    assert "ControlPort 127.0.0.1:9051" in rc
    assert "CookieAuthentication 1" in rc
    assert "MaxCircuitDirtiness 15" in rc
    assert str(tmp_path) in rc


def test_torrc_includes_bridges_and_exit_pinning(tmp_path: Path):
    config = TorConfig(bridges="obfs4 1.2.3.4:443 ABC cert=xyz iat-mode=0\n"
                                 "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72",
                       strict_nodes="{us},{de}")
    rc = TorManager(config, data_dir=tmp_path).torrc()
    assert "UseBridges 1" in rc
    assert "obfs4 1.2.3.4:443" in rc
    assert "StrictNodes 1" in rc
    assert "ExitNodes {us},{de}" in rc


def test_status_summary_states():
    assert "not installed" in TorStatus(installed=False).summary()
    ready = TorStatus(installed=True, running=True, socks_ok=True, bootstrap=100, version="0.4.8")
    assert ready.usable
    assert "socks=up" in ready.summary()


def test_start_fails_cleanly_without_tor(tmp_path: Path):
    manager = TorManager(TorConfig(), data_dir=tmp_path)
    with patch.object(TorManager, "installed", return_value=False):
        with patch.object(TorManager, "status", return_value=TorStatus(installed=False)):
            with pytest.raises(TorError, match="not installed"):
                manager.start()


# --------------------------------------------------------------------------- #
#  rotator
# --------------------------------------------------------------------------- #
def test_iprecord_line_format():
    line = IPRecord(ip="185.220.101.4", is_tor=True, index=3).line()
    assert "185.220.101.4" in line
    assert "tor" in line
    assert "#003" in line


def test_rotator_uses_socks_proxy():
    config = TorConfig(socks_host="127.0.0.1", socks_port=9050)
    rotator = IPRotator(TorManager(config), config)
    assert rotator.proxies()["https"] == "socks5h://127.0.0.1:9050"


def test_current_ip_parses_tor_api(monkeypatch):
    config = TorConfig()
    rotator = IPRotator(TorManager(config), config)
    response = MagicMock()
    response.json.return_value = {"IP": "185.220.101.4", "IsTor": True}
    response.headers = {"Content-Type": "application/json"}
    response.raise_for_status.return_value = None
    monkeypatch.setattr("redstrike.tor.rotator.requests.get", lambda *a, **k: response)
    record = rotator.current_ip()
    assert record.ip == "185.220.101.4"
    assert record.is_tor
    assert record.index == 1


def test_assert_anonymous_raises_when_not_tor(monkeypatch):
    config = TorConfig(require_tor=True)
    rotator = IPRotator(TorManager(config), config)
    monkeypatch.setattr(rotator, "current_ip", lambda: IPRecord(ip="1.2.3.4", is_tor=False))
    with pytest.raises(TorError, match="NOT going through Tor"):
        rotator.assert_anonymous()


def test_rotate_changes_reported_ip(monkeypatch):
    config = TorConfig()
    rotator = IPRotator(TorManager(config), config)
    manager = MagicMock()
    manager.controller.return_value.__enter__.return_value.new_identity.return_value = True
    rotator.manager = manager
    sequence = iter([IPRecord(ip="10.0.0.1"), IPRecord(ip="10.0.0.2")])

    def fake_current_ip(*a, **k):
        record = next(sequence)
        rotator.history.append(record)
        return record

    monkeypatch.setattr(rotator, "current_ip", fake_current_ip)
    first = rotator.current_ip()
    second = rotator.rotate()
    assert first.ip == "10.0.0.1"
    assert second.ip == "10.0.0.2"
    assert rotator.rotation_count == 1
    assert rotator.report()["unique_exit_ips"] == 2
