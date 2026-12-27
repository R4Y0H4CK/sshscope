from __future__ import annotations

import json
import sqlite3

from sshscope import vuln_db


def test_osv_package_filter_accepts_known_ssh_implementations():
    record = {
        "id": "GHSA-test",
        "affected": [{
            "package": {"name": "paramiko", "ecosystem": "PyPI"}
        }],
    }
    assert vuln_db._osv_package_matches(record) == ("PyPI", "paramiko")


def test_osv_package_filter_rejects_unrelated_packages():
    record = {
        "id": "GHSA-other",
        "affected": [{
            "package": {"name": "requests", "ecosystem": "PyPI"}
        }],
    }
    assert vuln_db._osv_package_matches(record) == (None, None)


def test_nvd_relevance_checks_description_and_cpe():
    description = {
        "descriptions": [{"lang": "en", "value": "A flaw in OpenSSH allows..."}],
        "configurations": [],
    }
    cpe = {
        "descriptions": [],
        "configurations": [{
            "nodes": [{
                "cpeMatch": [{
                    "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                    "vulnerable": True,
                }]
            }]
        }],
    }
    unrelated = {"descriptions": [{"lang": "en", "value": "Unrelated issue"}]}
    assert vuln_db._nvd_relevant(description)
    assert vuln_db._nvd_relevant(cpe)
    assert not vuln_db._nvd_relevant(unrelated)


def test_upsert_is_idempotent_and_updates_existing_record(monkeypatch, tmp_path):
    monkeypatch.setenv("SSH_SCOPE_DATA_DIR", str(tmp_path))
    with vuln_db._connect() as con:
        first = {"id": "CVE-2026-1000", "lastModified": "2026-01-01T00:00:00Z"}
        second = {"id": "CVE-2026-1000", "lastModified": "2026-01-02T00:00:00Z"}
        assert vuln_db._upsert(con, "NVD", first["id"], first) == "added"
        assert vuln_db._upsert(con, "NVD", second["id"], second) == "updated"
        assert vuln_db._upsert(con, "NVD", second["id"], second) == "unchanged"
        row = con.execute(
            "SELECT payload FROM vulnerability WHERE source='NVD' AND vuln_id=?",
            (first["id"],),
        ).fetchone()
    assert json.loads(row[0])["lastModified"] == second["lastModified"]


def test_local_database_paths_are_outside_project(monkeypatch, tmp_path):
    monkeypatch.setenv("SSH_SCOPE_DATA_DIR", str(tmp_path / "sshscope-data"))
    assert vuln_db.database_path() == tmp_path / "sshscope-data" / "vulnerabilities.sqlite3"

from sshscope import cve
from sshscope.cli import build_parser
from sshscope.banner import parse_ssh_banner


def test_cli_exposes_targetlist_and_database_update_options():
    parser = build_parser()
    args = parser.parse_args(["--targetlist", "hosts.txt"])
    assert args.targetlist == "hosts.txt"
    assert args.target is None
    update = parser.parse_args(["--updateDBs"])
    assert update.updateDBs is True


def test_query_osv_local_returns_exact_and_range_candidates(monkeypatch, tmp_path):
    monkeypatch.setenv("SSH_SCOPE_DATA_DIR", str(tmp_path))
    exact = {
        "id": "DEBIAN-CVE-2026-1234",
        "summary": "OpenSSH issue",
        "affected": [{
            "package": {"name": "openssh", "ecosystem": "Debian"},
            "versions": ["1:9.2p1-1"],
        }],
    }
    ranged = {
        "id": "DEBIAN-CVE-2026-1235",
        "summary": "OpenSSH range issue",
        "affected": [{
            "package": {"name": "openssh", "ecosystem": "Debian"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.2p1-2"}]}],
        }],
    }
    with vuln_db._connect() as con:
        vuln_db._upsert(con, "OSV", exact["id"], exact, "Debian", "openssh")
        vuln_db._upsert(con, "OSV", ranged["id"], ranged, "Debian", "openssh")
    result = cve.query_osv_local("openssh-server", "Debian", "1:9.2p1-1")
    assert {item["id"]: item["status"] for item in result["items"]} == {
        "DEBIAN-CVE-2026-1234": "OSV_EXACT_AFFECTED_VERSION",
        "DEBIAN-CVE-2026-1235": "OSV_RANGE_REQUIRES_ECOSYSTEM_VALIDATION",
    }


def test_query_nvd_local_uses_cached_records_without_network(monkeypatch):
    record = {
        "id": "CVE-2026-10001",
        "descriptions": [{"lang": "en", "value": "OpenSSH vulnerability"}],
        "metrics": {},
        "configurations": [{
            "nodes": [{
                "operator": "OR",
                "cpeMatch": [{
                    "vulnerable": True,
                    "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": "9.0",
                    "versionEndExcluding": "10.0",
                }],
            }]
        }],
    }
    monkeypatch.setattr(vuln_db, "get_nvd_records", lambda: [record])
    banner = parse_ssh_banner("SSH-2.0-OpenSSH_9.2p1")
    result = cve.query_nvd_local(banner)
    assert len(result["items"]) == 1
    assert result["items"][0]["id"] == "CVE-2026-10001"
    assert result["items"][0]["applicability"] in {"LIKELY_AFFECTED", "POTENTIAL"}


def test_osv_incremental_imports_only_records_after_cursor(monkeypatch, tmp_path):
    monkeypatch.setenv("SSH_SCOPE_DATA_DIR", str(tmp_path))
    with vuln_db._connect() as con:
        con.execute(
            "INSERT INTO sync_state(source,cursor,completed_at,record_count) VALUES(?,?,?,?)",
            ("OSV", "2026-12-20T00:00:00+00:00", "2026-12-20T00:00:00+00:00", 0),
        )
    csv_data = (
        "2026-12-25T00:00:00Z,PyPI/GHSA-NEW\n"
        "2026-12-20T00:00:00Z,PyPI/GHSA-OLD\n"
    ).encode()
    monkeypatch.setattr(vuln_db, "_http_bytes", lambda url: csv_data)
    fetched = []
    def fake_json(url):
        fetched.append(url)
        return {
            "id": "GHSA-NEW",
            "modified": "2026-12-25T00:00:00Z",
            "affected": [{
                "package": {"name": "paramiko", "ecosystem": "PyPI"},
                "versions": ["3.5.0"],
            }],
        }
    monkeypatch.setattr(vuln_db, "_http_json", fake_json)
    with vuln_db._connect() as con:
        added, updated, cursor = vuln_db._sync_osv_incremental(con)
        records = con.execute(
            "SELECT vuln_id FROM vulnerability WHERE source='OSV'"
        ).fetchall()
    assert (added, updated) == (1, 0)
    assert cursor == "2026-12-25T00:00:00Z"
    assert len(fetched) == 1
    assert records == [("GHSA-NEW",)]


def test_targetlist_scans_each_unique_target_once(monkeypatch, tmp_path):
    from sshscope import cli as cli_module

    target_file = tmp_path / "targets.txt"
    target_file.write_text(
        "192.0.2.10\n# ignored comment\nserver.example\n192.0.2.10\n",
        encoding="utf-8",
    )
    probed = []
    monkeypatch.setattr(cli_module, "_ensure_local_database", lambda: None)
    monkeypatch.setattr(
        cli_module,
        "probe_ssh",
        lambda target, port, timeout: (
            probed.append(target)
            or {"banner": "SSH-2.0-OpenSSH_9.2p1", "algorithms": {}}
        ),
    )
    monkeypatch.setattr(
        cli_module, "parse_ssh_banner",
        lambda banner: {"product": None, "upstream_version": None,
                        "supported_for_nvd_matching": False},
    )
    monkeypatch.setattr(cli_module, "evaluate", lambda algorithms: {"pqc": {}, "counts": {}})
    monkeypatch.setattr(cli_module, "render_console", lambda *args, **kwargs: "")
    monkeypatch.setattr(cli_module, "write_reports", lambda *args, **kwargs: [])

    result = cli_module.main(["--targetlist", str(target_file), "--no-cve"])
    assert result == 0
    assert probed == ["192.0.2.10", "server.example"]


def test_cli_exposes_explicit_database_install_option():
    args = build_parser().parse_args(["--install", "dbs"])
    assert args.install == "dbs"
    assert args.target is None
    assert args.updateDBs is False


def test_scan_does_not_initialize_or_update_database(monkeypatch, tmp_path, capsys):
    from sshscope import cli as cli_module

    monkeypatch.setenv("SSH_SCOPE_DATA_DIR", str(tmp_path / "missing-db"))
    called = []
    monkeypatch.setattr(vuln_db, "initialize_or_update", lambda **kwargs: called.append(True))
    monkeypatch.setattr(cli_module, "probe_ssh", lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("probe must not run")))

    result = cli_module.main(["--target", "192.0.2.44"])
    output = capsys.readouterr()
    assert result == 2
    assert not called
    assert "sshscope --install dbs" in output.err


def test_database_is_initialized_only_when_both_sources_have_state(monkeypatch, tmp_path):
    monkeypatch.setenv("SSH_SCOPE_DATA_DIR", str(tmp_path))
    assert not vuln_db.is_initialized()
    with vuln_db._connect() as con:
        con.execute(
            "INSERT INTO sync_state(source,cursor,completed_at,record_count) VALUES(?,?,?,?)",
            ("NVD", "2026-12-26T00:00:00+00:00", "2026-12-26T00:00:00+00:00", 12),
        )
    assert not vuln_db.is_initialized()
    with vuln_db._connect() as con:
        con.execute(
            "INSERT INTO sync_state(source,cursor,completed_at,record_count) VALUES(?,?,?,?)",
            ("OSV", "2026-12-26T00:00:00+00:00", "2026-12-26T00:00:00+00:00", 5),
        )
    assert vuln_db.is_initialized()
