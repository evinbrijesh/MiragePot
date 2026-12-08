"""Tests for SIEM export, enrichment, actor correlation, and IOC export."""

import json
from pathlib import Path

import pytest

from miragepot.siem_export import (
    session_to_cef,
    session_to_json_events,
    session_to_syslog,
    ship_session,
    ship_syslog,
)
from miragepot.session_export import SessionData, SessionCommand
from miragepot.enrichment import enrich_ip, _lookup_geoip_api, _load_reputation_feeds
from miragepot.actor_correlation import correlate_sessions, save_actors, load_actors
from miragepot.ioc_export import build_iocs, to_misp_event, to_misp_json, to_csv, export
from miragepot.config import get_config, reload_config


def _session(**overrides) -> SessionData:
    base = dict(
        session_id="sess-1",
        attacker_ip="1.2.3.4",
        attacker_port=51234,
        login_time="2025-01-01T00:00:00",
        logout_time="2025-01-01T00:10:00",
        duration_seconds=600.0,
        ssh_fingerprint={"client_version": "OpenSSH_8.9"},
        auth={"successful_username": "root", "auth_attempts": 3},
        pty_info={},
        commands=[
            SessionCommand(
                timestamp="2025-01-01T00:01:00",
                command="id",
                response="uid=0(root)",
                threat_score=10,
                delay_applied=0.0,
                cwd="/root",
            ),
            SessionCommand(
                timestamp="2025-01-01T00:02:00",
                command="cat /etc/shadow",
                response="root:$6$...",
                threat_score=80,
                delay_applied=0.0,
                cwd="/root",
            ),
        ],
        download_attempts=[{"tool": "wget", "source": "http://evil.example.com/x.sh", "destination": "/tmp/x.sh"}],
        ttp_summary={"risk_level": "high", "current_stage": "collection", "techniques_used": [{"technique_id": "T1003"}]},
        honeytokens_summary={"unique_tokens_accessed": 1, "exfiltration_attempts": 0},
        enrichment={"country": "US", "city": "Ashburn", "isp": "ExampleISP"},
    )
    base.update(overrides)
    return SessionData(**base)


def _write_log(logs_dir: Path, name: str, **fields) -> None:
    payload = {
        "session_id": name,
        "attacker_ip": "9.9.9.9",
        "attacker_port": 1234,
        "login_time": "2025-01-01T00:00:00",
        "logout_time": "2025-01-01T00:05:00",
        "duration_seconds": 300.0,
        "commands": [{"command": "uname -a", "response": "", "threat_score": 5}],
        "download_attempts": [],
        "ttp_summary": {"risk_level": "low", "techniques_used": []},
        "auth": {"successful_username": "root"},
        "ssh_fingerprint": {"client_version": "OpenSSH_8.9"},
    }
    payload.update(fields)
    (logs_dir / f"session_{name}.json").write_text(json.dumps(payload))


class TestSIEMExport:
    def test_cef_has_header_and_summary(self):
        lines = session_to_cef(_session())
        assert lines[0].startswith("CEF:0|MiragePot|MiragePot|")
        assert "session_end" in lines[0]
        assert "src=1.2.3.4" in lines[0]

    def test_cef_high_threat_commands_only(self):
        lines = session_to_cef(_session())
        cmd_lines = [l for l in lines if "high_threat_command" in l]
        assert len(cmd_lines) == 1  # only the threat_score=80 command
        assert "cat /etc/shadow" in cmd_lines[0]

    def test_json_events_parse(self):
        events = [json.loads(l) for l in session_to_json_events(_session())]
        assert events[0]["event_type"] == "session_end"
        assert events[0]["src_ip"] == "1.2.3.4"
        assert any(e["event_type"] == "download_attempt" for e in events)

    def test_syslog_wraps_cef(self):
        lines = session_to_syslog(_session(), "cef")
        assert all(l.startswith("<134>") and "miragepot:" in l for l in lines)
        assert "CEF:0|" in lines[0]

    def test_syslog_json_format(self):
        lines = session_to_syslog(_session(), "json")
        assert '"event_type"' in lines[0]

    def test_ship_session_disabled_noop(self, monkeypatch):
        monkeypatch.setenv("MIRAGEPOT_SIEM_ENABLED", "false")
        reload_config()
        assert ship_session(_session()) == 0
        reload_config()

    def test_ship_syslog_bad_host_returns_zero(self):
        assert ship_syslog(["<134>test"], "", 514) == 0


class TestEnrichment:
    def test_disabled_returns_empty(self, monkeypatch):
        monkeypatch.setenv("MIRAGEPOT_ENRICHMENT_ENABLED", "false")
        reload_config()
        assert enrich_ip("8.8.8.8") == {}
        reload_config()

    def test_private_ip_short_circuits(self, monkeypatch):
        monkeypatch.setenv("MIRAGEPOT_ENRICHMENT_ENABLED", "true")
        reload_config()
        result = enrich_ip("192.168.1.1")
        assert result.get("private") is True
        reload_config()

    def test_geoip_api_parsing(self, monkeypatch):
        class FakeResp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self):
                return json.dumps({
                    "status": "success", "country": "United States",
                    "regionName": "Virginia", "city": "Ashburn",
                    "lat": 39.0, "lon": -77.5,
                    "isp": "ExampleISP", "org": "Example Org",
                    "as": "AS12345 Example",
                }).encode()
        monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: FakeResp())
        data = _lookup_geoip_api("8.8.8.8", timeout=5)
        assert data["country"] == "United States"
        assert data["city"] == "Ashburn"
        assert data["asn"] == "AS12345 Example"

    def test_reputation_feeds_empty_by_default(self):
        assert _load_reputation_feeds() == set()


class TestActorCorrelation:
    def test_same_ip_merges(self, tmp_path):
        logs = tmp_path / "logs"
        logs.mkdir()
        _write_log(logs, "s1", attacker_ip="9.9.9.9")
        _write_log(logs, "s2", attacker_ip="9.9.9.9", commands=[
            {"command": "id", "response": "", "threat_score": 5},
            {"command": "cat /etc/passwd", "response": "", "threat_score": 60},
        ])
        _write_log(logs, "s3", attacker_ip="8.8.8.8",
                   ssh_fingerprint={"client_version": "Dropbear_2020"},
                   commands=[{"command": "wget http://x/y", "response": "", "threat_score": 3}],
                   auth={"successful_username": "admin"})

        doc = correlate_sessions(logs)
        assert doc["session_count"] == 3
        assert doc["actor_count"] == 2
        big = max(doc["actors"], key=lambda a: a["session_count"])
        assert big["session_count"] == 2
        assert big["ips"] == ["9.9.9.9"]

    def test_save_and_load_roundtrip(self, tmp_path):
        doc = {"generated_at": "x", "session_count": 0, "actor_count": 0, "actors": []}
        out = tmp_path / "actors.json"
        save_actors(doc, out)
        assert load_actors(out)["actor_count"] == 0


class TestIOCExport:
    def test_extracts_ip_url_domain(self, tmp_path):
        logs = tmp_path / "logs"
        logs.mkdir()
        _write_log(
            logs, "s1", attacker_ip="5.6.7.8",
            download_attempts=[{
                "tool": "wget",
                "source": "http://evil.example.com/payload.sh",
                "destination": "/tmp/payload.sh",
            }],
            commands=[
                {"command": "cat /etc/shadow", "response": "", "threat_score": 90},
                {"command": "ls", "response": "", "threat_score": 1},
            ],
        )
        iocs = build_iocs(logs)
        types = {a["type"] for a in iocs["attributes"]}
        values = {a["value"] for a in iocs["attributes"]}
        assert "ip-src" in types and "5.6.7.8" in values
        assert "url" in types
        assert "domain" in types and "evil.example.com" in values
        assert "filename" in types and "payload.sh" in values
        # notable command surfaced as 'other'
        assert any(a["type"] == "other" and "etc/shadow" in a["value"] for a in iocs["attributes"])

    def test_misp_event_shape(self):
        iocs = {"generated_at": "2025-01-01T00:00:00+00:00", "attribute_count": 1,
                "attributes": [{"type": "ip-src", "category": "External Attack Source",
                                "value": "1.1.1.1", "comment": "", "to_ids": True}]}
        event = to_misp_event(iocs)
        assert "Event" in event and "Attribute" in event["Event"]
        assert event["Event"]["Attribute"][0]["type"] == "ip-src"
        # json round-trip
        json.loads(to_misp_json(iocs))

    def test_csv_output(self):
        iocs = {"attributes": [{"type": "ip-src", "category": "c", "value": "1.1.1.1",
                                "comment": "x", "to_ids": True}]}
        csv_out = to_csv(iocs)
        assert "type,category,value" in csv_out
        assert "ip-src" in csv_out

    def test_export_misp_default(self, tmp_path):
        logs = tmp_path / "logs"
        logs.mkdir()
        out = export(logs, fmt="misp")
        parsed = json.loads(out)
        assert "Event" in parsed
