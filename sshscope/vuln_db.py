"""Local SSH-focused NVD and OSV vulnerability cache.

The database is deliberately independent from the SSH probing/policy engine.
Network synchronization is performed only during first CLI use or when the
operator explicitly requests --updateDBs.
"""
from __future__ import annotations

import csv
import contextlib
import io
import json
import os
import re
import sqlite3
import tempfile
import time
import urllib.parse
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_BUCKET = "https://storage.googleapis.com/osv-vulnerabilities"
MAX_HTTP_BYTES = 512 * 1024 * 1024
HTTP_TIMEOUT = 60
PAGE_SIZE = 2000

# Product names are deliberately curated. Additions should be reviewed to avoid
# importing CVEs that merely mention SSH incidentally.
NVD_TERMS = ("Paramiko", "AsyncSSH", "Apache MINA SSHD", "JSch SSH")
NVD_CPE_MATCH_STRINGS = (
    "cpe:2.3:a:openbsd:openssh",
    "cpe:2.3:a:matt_johnston:dropbear",
    "cpe:2.3:a:libssh:libssh",
    "cpe:2.3:a:libssh2:libssh2",
    "cpe:2.3:a:putty:putty",
    "cpe:2.3:a:debian:openssh",
    "cpe:2.3:a:apache:mina_sshd",
    "cpe:2.3:a:jcraft:jsch",
    "cpe:2.3:a:bitvise:bitvise_ssh_server",
    "cpe:2.3:a:bitvise:bitvise_ssh_client",
)
OSV_ECOSYSTEMS = (
    "Debian", "Ubuntu", "Alpine", "PyPI", "Go", "crates.io",
    "npm", "Maven", "NuGet", "RubyGems", "Packagist",
)
OSV_PACKAGES = {
    "openssh", "openssh-server", "openssh-client", "dropbear",
    "libssh", "libssh2", "putty", "paramiko", "asyncssh",
    "apache-mina-sshd", "mina-sshd", "jsch", "mwiede-jsch",
    "golang.org/x/crypto", "golang.org/x/crypto/ssh",
     "ssh2", "node-ssh", "russh", "ssh2-config", "ssh.net",
    "com.jcraft:jsch", "com.github.mwiede:jsch",
    "org.apache.sshd:sshd-core", "net.schmizz:sshj",
}
NORMALIZED_OSV_PACKAGES = {name.lower().replace("_", "-") for name in OSV_PACKAGES}
LOCK_WAIT_SECONDS = 120.0

def data_dir() -> Path:
    override = os.environ.get("SSH_SCOPE_DATA_DIR")
    if override:
        return Path(override).expanduser()
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local"))
        return base / "SSHScope"
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "sshscope"

def database_path() -> Path:
    return data_dir() / "vulnerabilities.sqlite3"

def _connect() -> sqlite3.Connection:
    path = database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path, timeout=30)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("""CREATE TABLE IF NOT EXISTS vulnerability (
        source TEXT NOT NULL, vuln_id TEXT NOT NULL, ecosystem TEXT,
        package_name TEXT, modified TEXT, payload TEXT NOT NULL,
        PRIMARY KEY(source, vuln_id))""")
    con.execute("""CREATE TABLE IF NOT EXISTS sync_state (
        source TEXT PRIMARY KEY, cursor TEXT, completed_at TEXT,
        record_count INTEGER NOT NULL DEFAULT 0)""")
    con.execute("""CREATE TABLE IF NOT EXISTS sync_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL,
        started_at TEXT NOT NULL, completed_at TEXT, status TEXT NOT NULL,
        added INTEGER NOT NULL DEFAULT 0, updated INTEGER NOT NULL DEFAULT 0,
        message TEXT)""")
    con.execute("CREATE INDEX IF NOT EXISTS idx_vulnerability_package ON vulnerability(source, ecosystem, package_name)")
    con.execute("CREATE INDEX IF NOT EXISTS idx_vulnerability_modified ON vulnerability(source, modified)")
    return con

def _http_bytes(url: str, timeout: float = HTTP_TIMEOUT) -> bytes:
    headers = {
        "User-Agent": "SSHScope/1.0.2 (local vulnerability database)",
        "Accept": "application/json,text/csv,application/zip,*/*",
    }
    api_key = os.environ.get("NVD_API_KEY")
    if api_key and url.startswith(NVD_URL):
        headers["apiKey"] = api_key
    req = urllib.request.Request(url, headers=headers)
    last_error = None
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                chunks, total = [], 0
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_HTTP_BYTES:
                        raise ValueError(f"Provider response exceeds {MAX_HTTP_BYTES} bytes")
                    chunks.append(chunk)
            return b"".join(chunks)
        except urllib.error.HTTPError as exc:
            last_error = exc
            if exc.code not in {429, 500, 502, 503, 504} or attempt == 3:
                raise
            retry_after = exc.headers.get("Retry-After") if exc.headers else None
            try:
                delay = min(max(float(retry_after), 1.0), 30.0) if retry_after else min(2 ** attempt, 8)
            except ValueError:
                delay = min(2 ** attempt, 8)
            time.sleep(delay)
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            last_error = exc
            if attempt == 3:
                break
            time.sleep(min(2 ** attempt, 8))
    raise RuntimeError(f"Unable to download provider resource: {last_error}") from last_error


def _download_archive(url: str) -> Path:
    """Stream an OSV ecosystem archive to disk to avoid holding ZIPs in RAM."""
    request = urllib.request.Request(url, headers={
        "User-Agent": "SSHScope/1.0.2 (local vulnerability database)",
        "Accept": "application/zip,application/octet-stream",
    })
    fd, filename = tempfile.mkstemp(prefix="sshscope-osv-", suffix=".zip")
    os.close(fd)
    path = Path(filename)
    total = 0
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as response, path.open("wb") as output:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > 2 * 1024 * 1024 * 1024:
                    raise ValueError("OSV ecosystem archive exceeds 2 GiB safety limit")
                output.write(chunk)
        return path
    except Exception:
        path.unlink(missing_ok=True)
        raise


def _http_json(url: str) -> dict:
    data = json.loads(_http_bytes(url).decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Provider returned a non-object JSON response")
    return data

def _upsert(con: sqlite3.Connection, source: str, vuln_id: str,
            payload: dict, ecosystem: str | None = None,
            package_name: str | None = None) -> str:
    modified = payload.get("lastModified") or payload.get("modified")
    serialized = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, sort_keys=True)
    existing = con.execute(
        "SELECT payload FROM vulnerability WHERE source=? AND vuln_id=?",
        (source, vuln_id),
    ).fetchone()
    if existing and existing[0] == serialized:
        return "unchanged"
    con.execute("""INSERT INTO vulnerability
        (source,vuln_id,ecosystem,package_name,modified,payload)
        VALUES(?,?,?,?,?,?)
        ON CONFLICT(source,vuln_id) DO UPDATE SET
        ecosystem=excluded.ecosystem, package_name=excluded.package_name,
        modified=excluded.modified, payload=excluded.payload""",
        (source, vuln_id, ecosystem, package_name, modified, serialized))
    return "updated" if existing else "added"

def _nvd_relevant(cve: dict) -> bool:
    text = " ".join(
        str(d.get("value", "")) for d in cve.get("descriptions", [])
        if isinstance(d, dict)
    ).lower()
    refs = " ".join(
        str(r.get("url", "")) for r in cve.get("references", [])
        if isinstance(r, dict)
    ).lower()
    relevant_terms = ("openssh", "dropbear", "libssh", "libssh2", "putty",
                      "paramiko", "asyncssh", "mina sshd", "jsch")
    if any(term in text or term in refs for term in relevant_terms):
        return True
    def walk(value: Any) -> bool:
        if isinstance(value, dict):
            matches = value.get("cpeMatch", [])
            for match in matches if isinstance(matches, list) else []:
                if isinstance(match, dict):
                    criteria = str(match.get("criteria", "")).lower()
                    if any(term.replace(" ", "_") in criteria for term in
                           ("openssh", "dropbear", "libssh", "libssh2", "putty",
                            "paramiko", "asyncssh", "mina_sshd", "jsch")):
                        return True
            return any(walk(v) for k, v in value.items() if k != "cpeMatch")
        if isinstance(value, list):
            return any(walk(v) for v in value)
        return False
    return walk(cve.get("configurations", []))

def _nvd_pages(params: dict) -> Iterable[dict]:
    start = 0
    total = None
    while total is None or start < total:
        query = dict(params, resultsPerPage=PAGE_SIZE, startIndex=start)
        response = _http_json(f"{NVD_URL}?{urllib.parse.urlencode(query)}")
        time.sleep(0.7 if os.environ.get("NVD_API_KEY") else 6)
        entries = response.get("vulnerabilities", [])
        if not isinstance(entries, list):
            raise ValueError("NVD response has invalid vulnerabilities")
        total = response.get("totalResults", len(entries))
        for entry in entries:
            if isinstance(entry, dict) and isinstance(entry.get("cve"), dict):
                yield entry["cve"]
        if not entries:
            break
        start += len(entries)
        if len(entries) < PAGE_SIZE:
            break

def _sync_nvd(con: sqlite3.Connection, initial: bool) -> tuple[int, int]:
    state = con.execute("SELECT cursor FROM sync_state WHERE source='NVD'").fetchone()
    now = datetime.now(timezone.utc)
    added = updated = 0
    if not state or not state[0]:
        windows = [(None, None)]
    else:
        start = datetime.fromisoformat(state[0].replace("Z", "+00:00")) - timedelta(minutes=5)
        windows = []
        cursor = start
        while cursor < now:
            end = min(cursor + timedelta(days=120), now)
            windows.append((cursor, end))
            cursor = end
    # Query both product CPE match strings and implementation keywords.
    # Duplicate CVE IDs are safely upserted by the source/id primary key.
    searches = (
        [("virtualMatchString", value) for value in NVD_CPE_MATCH_STRINGS]
        + [("keywordSearch", value) for value in NVD_TERMS]
    )
    for start, end in windows:
        for parameter, value in searches:
            params = {parameter: value, "noRejected": ""}
            if start and end:
                params["lastModStartDate"] = start.strftime("%Y-%m-%dT%H:%M:%S.000Z")
                params["lastModEndDate"] = end.strftime("%Y-%m-%dT%H:%M:%S.000Z")
            for cve in _nvd_pages(params):
                if not cve.get("id") or not _nvd_relevant(cve):
                    continue
                status = _upsert(con, "NVD", str(cve.get("id")), cve)
                added += status == "added"
                updated += status == "updated"
    con.execute("""INSERT INTO sync_state(source,cursor,completed_at,record_count)
        VALUES('NVD',?,?,?) ON CONFLICT(source) DO UPDATE SET
        cursor=excluded.cursor, completed_at=excluded.completed_at,
        record_count=excluded.record_count""",
        (now.isoformat(), now.isoformat(),
         con.execute("SELECT COUNT(*) FROM vulnerability WHERE source='NVD'").fetchone()[0]))
    return added, updated

def _osv_package_matches(vuln: dict) -> tuple[str | None, str | None]:
    for affected in vuln.get("affected", []) if isinstance(vuln.get("affected"), list) else []:
        package = affected.get("package", {}) if isinstance(affected, dict) else {}
        name = str(package.get("name", "")).strip()
        ecosystem = str(package.get("ecosystem", "")).strip()
        normalized = name.lower().replace("_", "-")
        if normalized in NORMALIZED_OSV_PACKAGES:
            return ecosystem, name
        # Some OSV distro packages carry architecture/source suffixes.
        if any(normalized == p or normalized.startswith(p + ":") for p in
               ("openssh", "openssh-server", "openssh-client", "dropbear", "libssh", "libssh2")):
            return ecosystem, name
    return None, None

def _sync_osv_initial(con: sqlite3.Connection) -> tuple[int, int]:
    added = updated = 0
    for ecosystem in OSV_ECOSYSTEMS:
        archive_path = _download_archive(
            f"{OSV_BUCKET}/{urllib.parse.quote(ecosystem, safe='')}/all.zip"
        )
        try:
            with zipfile.ZipFile(archive_path) as zf:
                for member in zf.infolist():
                    if member.is_dir() or not member.filename.lower().endswith(".json"):
                        continue
                    # Reject suspicious archive members and oversized individual records.
                    name = member.filename.replace("\\", "/")
                    if name.startswith("/") or ".." in name.split("/") or member.file_size > 5 * 1024 * 1024:
                        continue
                    try:
                        vuln = json.loads(zf.read(member).decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError, RuntimeError):
                        continue
                    if not isinstance(vuln, dict):
                        continue
                    found_ecosystem, package = _osv_package_matches(vuln)
                    if not found_ecosystem:
                        continue
                    vuln_id = str(vuln.get("id") or Path(name).stem)
                    status = _upsert(con, "OSV", vuln_id, vuln, found_ecosystem, package)
                    added += status == "added"
                    updated += status == "updated"
        finally:
            archive_path.unlink(missing_ok=True)
    return added, updated

def _sync_osv_incremental(con: sqlite3.Connection) -> tuple[int, int, str | None]:
    state = con.execute("SELECT cursor FROM sync_state WHERE source='OSV'").fetchone()
    previous = state[0] if state else None
    previous_dt = (
        datetime.fromisoformat(previous.replace("Z", "+00:00"))
        if previous else None
    )
    raw = _http_bytes(f"{OSV_BUCKET}/modified_id.csv").decode("utf-8", errors="replace")
    reader = csv.reader(io.StringIO(raw))
    added = updated = 0
    ecosystems = set(OSV_ECOSYSTEMS)
    pending = []
    watermark = previous
    for row in reader:
        if len(row) < 2:
            continue
        modified, path = row[0].strip(), row[1].strip()
        try:
            modified_dt = datetime.fromisoformat(modified.replace("Z", "+00:00"))
        except ValueError:
            continue
        if not pending and (previous_dt is None or modified_dt > previous_dt):
            watermark = modified
        if previous_dt and modified_dt <= previous_dt:
            continue
        parts = path.split("/", 1)
        if len(parts) != 2 or parts[0] not in ecosystems:
            continue
        pending.append((modified, parts[0], parts[1]))
    # Fetch only potentially relevant records. The package filter is applied
    # after retrieval; no unrelated record is persisted locally.
    for modified, ecosystem, vuln_id in pending:
        safe_id = urllib.parse.quote(vuln_id, safe="")
        try:
            vuln = _http_json(
                f"{OSV_BUCKET}/{urllib.parse.quote(ecosystem, safe='')}/{safe_id}.json"
            )
        except Exception as exc:
            raise RuntimeError(
                f"OSV incremental record fetch failed for {vuln_id}: {exc}"
            ) from exc
        found_ecosystem, package = _osv_package_matches(vuln)
        if not found_ecosystem:
            con.execute(
                "DELETE FROM vulnerability WHERE source='OSV' AND vuln_id=?",
                (vuln_id,),
            )
            continue
        status = _upsert(
            con, "OSV", str(vuln.get("id") or vuln_id),
            vuln, found_ecosystem, package,
        )
        added += status == "added"
        updated += status == "updated"
    return added, updated, watermark

def sync_status() -> dict:
    """Return per-source synchronization metadata without contacting providers."""
    path = database_path()
    if not path.exists():
        return {}
    try:
        with _connect() as con:
            return {
                source: {"cursor": cursor, "completed_at": completed, "record_count": count}
                for source, cursor, completed, count in con.execute(
                    "SELECT source,cursor,completed_at,record_count FROM sync_state"
                )
            }
    except sqlite3.Error:
        return {}


def is_initialized() -> bool:
    """True only when both NVD and OSV have completed a local sync."""
    status = sync_status()
    return all(
        source in status and bool(status[source].get("completed_at"))
        for source in ("NVD", "OSV")
    )

def _initialize_or_update_unlocked(force: bool = False) -> dict:
    path = database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    initial = not path.exists() or not is_initialized()
    result = {"database": str(path), "initial": initial, "sources": {}}
    with _connect() as con:
        for source, func in (("NVD", _sync_nvd),):
            started = datetime.now(timezone.utc).isoformat()
            try:
                added, updated = func(con, initial)
                con.commit()
                result["sources"][source] = {"status": "initialized" if initial else "updated",
                    "added": added, "updated": updated}
            except Exception as exc:
                con.rollback()
                result["sources"][source] = {"status": "error", "error": str(exc)}
        started = datetime.now(timezone.utc).isoformat()
        try:
            osv_initial = not con.execute(
                "SELECT 1 FROM sync_state WHERE source='OSV'").fetchone()
            if osv_initial:
                added, updated = _sync_osv_initial(con)
                osv_cursor = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
            else:
                added, updated, osv_cursor = _sync_osv_incremental(con)
                if not osv_cursor:
                    osv_cursor = datetime.now(timezone.utc).isoformat()
            con.execute("""INSERT INTO sync_state(source,cursor,completed_at,record_count)
                VALUES('OSV',?,?,?) ON CONFLICT(source) DO UPDATE SET
                cursor=excluded.cursor, completed_at=excluded.completed_at,
                record_count=excluded.record_count""",
                (osv_cursor, datetime.now(timezone.utc).isoformat(),
                 con.execute("SELECT COUNT(*) FROM vulnerability WHERE source='OSV'").fetchone()[0]))
            con.commit()
            result["sources"]["OSV"] = {"status": "initialized" if osv_initial else "updated",
                "added": added, "updated": updated}
        except Exception as exc:
            con.rollback()
            result["sources"]["OSV"] = {"status": "error", "error": str(exc)}
    result["success"] = all(v["status"] != "error" for v in result["sources"].values())
    return result

def get_nvd_records() -> list[dict]:
    if not database_path().exists():
        return []
    with _connect() as con:
        rows = con.execute("SELECT payload FROM vulnerability WHERE source='NVD' ORDER BY vuln_id").fetchall()
    return [json.loads(row[0]) for row in rows]

def get_osv_records(package: str | None = None, ecosystem: str | None = None) -> list[dict]:
    if not database_path().exists():
        return []
    sql = "SELECT payload FROM vulnerability WHERE source='OSV'"
    args: list[str] = []
    if package:
        sql += " AND lower(package_name)=lower(?)"
        args.append(package)
    if ecosystem:
        sql += " AND lower(ecosystem)=lower(?)"
        args.append(ecosystem)
    with _connect() as con:
        rows = con.execute(sql + " ORDER BY vuln_id", args).fetchall()
    return [json.loads(row[0]) for row in rows]

@contextlib.contextmanager
def _database_update_lock():
    """Serialize refreshes with a bounded wait and guaranteed descriptor cleanup."""
    lock_path = database_path().with_suffix(".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = lock_path.open("a+b")
    locked = False
    deadline = time.monotonic() + LOCK_WAIT_SECONDS
    try:
        if os.name == "nt":
            import msvcrt
            handle.seek(0, os.SEEK_END)
            if handle.tell() == 0:
                handle.write(b"0")
                handle.flush()
            while not locked:
                try:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    locked = True
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(
                            f"Timed out waiting {LOCK_WAIT_SECONDS:.0f}s for database lock: {lock_path}"
                        )
                    time.sleep(0.25)
        else:
            import fcntl
            while not locked:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(
                            f"Timed out waiting {LOCK_WAIT_SECONDS:.0f}s for database lock: {lock_path}"
                        )
                    time.sleep(0.25)
        yield
    finally:
        if locked:
            try:
                if os.name == "nt":
                    import msvcrt
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            finally:
                handle.close()
        else:
            handle.close()


def initialize_or_update(force: bool = False) -> dict:
    """Public synchronized entry point for initial load and incremental updates."""
    with _database_update_lock():
        return _initialize_or_update_unlocked(force=force)
