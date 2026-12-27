# SSHScope 1.0.1 — Implementation and verification notes

Review date: 2026-12-26
Baseline archive: `SSHSecurity-r4y0h4ck-auditor-main(1).zip`.
Scope: package rebrand, local vulnerability database subsystem, first-run initialization, manual database refresh and target-list CLI.

## Baseline verification

- The supplied source archive was executed before modifications.
- Baseline test result: 184 passed.
- The archive supplied for this work still contained the old `sshsa` namespace, package name `ssh-security-auditor` and version `0.3.0`; those were migrated in the working copy.

## 1.0.1 implementation

- Distribution: `sshscope`; Python namespace: `sshscope`; CLI: `sshscope`; version: `1.0.1`.
- Added `sshscope/vuln_db.py` for local SQLite storage, NVD synchronization, OSV data import, source-specific synchronization state and serialized refresh.
- Normal CLI scans use the local database. `--updateDBs` (also `--update-dbs`) performs provider synchronization.
- First CLI use initializes missing databases automatically. A pip/setuptools network post-install hook is intentionally not used because it is not a reliable or safe packaging lifecycle contract.
- `--targetlist` (also `--target-list`) accepts one target per line, ignores blank/comment lines and removes duplicates.
- Existing algorithm policy, SSH probe, banner parser, handshake, report rendering and NVD CPE applicability evaluator are retained.
- OSV local results explicitly distinguish exact affected versions from range-based candidates. The latter are not represented as confirmed matches because version semantics vary by ecosystem.

## Verification performed in the build environment

- `python -m compileall -q sshscope tests`: passed.
- `python -m pytest -q`: 194 passed.
- `python -m sshscope.cli --help`: passed; new options displayed.
- `python -m sshscope.cli --lang es --help`: passed; target-list help localized.
- Built `sshscope-1.0.1-py3-none-any.whl` successfully using the environment's installed build backend (`--no-build-isolation`).
- Installed the wheel into a clean target directory; `import sshscope` returned version `1.0.1`.
- Executed the installed `sshscope --help` entry point successfully.

## Verification limitations

- Live NVD/OSV synchronization was not executed in this build environment; the network is unavailable to the Python runtime. The API ingestion must be exercised from Kali Linux.
- No real external SSH hosts were scanned as part of this source-level build.
- No Git commit, tag, push, or remote repository modification was performed.
- OSV's public API does not provide an unversioned endpoint to enumerate every advisory for an arbitrary package. Initial import downloads selected ecosystem archives and filters records locally; the resulting SQLite database contains only records matching SSH package names, but the initial network transfer includes the selected archives.
- NVD results are discovered by a curated set of SSH implementation CPE match strings and keywords. The product catalogue is not an assertion that every SSH implementation or vendor advisory is covered.
- The local OSV package catalogue and version-range interpretation require ongoing maintenance and review. Exact-version entries are marked separately from ecosystem-range candidates.
- Remote banner-based CVE applicability remains an estimate; it cannot verify vendor backports, installed package revisions or exploitability.

