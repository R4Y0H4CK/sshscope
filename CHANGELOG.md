# Changelog

## 1.0.2 — 2027-01-01

- Fixed general cryptographic evaluation of advertised hybrid post-quantum KEX algorithms.
- All advertised cryptographic KEX algorithms now receive individual classifications and justifications, including approved hybrid KEX algorithms.
- Preserved independent post-quantum assessment and the distinction between advertised capabilities and verified negotiation.
- Improved terminal startup banner presentation.
- Validated against 205 automated tests.

## 1.0.1 — 2026-12-26

- Rebranded the distribution, Python namespace and executable as `sshscope` / `SSHScope`; version `1.0.1`.
- Added a local SQLite vulnerability cache for SSH-related NVD and OSV records.
- Separated package installation from vulnerability database installation: `pip install .` installs only the program, while `sshscope --install dbs` explicitly initializes the local SQLite NVD/OSV cache.
- Changed scans (`--target` and `--targetlist`) to use only an existing local database; scans never initialize, download, or update NVD/OSV data. Missing or incomplete databases produce explicit installation instructions.
- Kept `sshscope --updateDBs` as the operator-triggered incremental refresh operation.
- Added bounded database-lock waiting, explicit interruption handling, and preserved independently committed provider data when one source fails.
- Added `--targetlist` batch assessment with a single local database readiness check and local CVE reuse for the entire target list.
- Added recognition and policy evaluation for OpenSSH 10.6 hybrid host-signature algorithm `ssh-mldsa44-ed25519`, independently from the existing hybrid KEX assessment.
- Added KEXINIT-based reporting of hybrid PQC host-key advertisement, classical fallback, unverified experimental identifiers, and the limitation that advertisement does not prove signature selection or use.
- Kept the previous `@openssh.com` experimental suffix and other unstandardized ML-DSA identifiers at `REVIEW`; hybrid ML-DSA-44 + Ed25519 is not described as fully post-quantum identity.
- Extended console, HTML, JSON and EN/ES/PT presentation and regression tests for PQC host identity.
- Preserved the existing SSH probing, cryptographic policy, Terrapin, KEX PQC evaluation, banner parsing, report schema, CVE applicability and recursive NVD CPE evaluation logic.
- OSV initial import downloads selected ecosystem archives and stores only the SSH implementation/package records matched by the maintained package catalogue. Subsequent updates use OSV's incremental modified-record index.

## 0.3.0 — 2026-12-10

- Added independent, direction-specific assessment of SSH compression offers: `none` is SEGURO, delayed `zlib@openssh.com` is DÉBIL, and immediate `zlib` is INSEGURO.
- Added a Terrapin assessment based on ChaCha20-Poly1305, CBC + EtM combinations, and the server strict-KEX extension marker. Results explicitly distinguish advertised mitigation from possible exposure and do not claim negotiated vulnerability from KEXINIT.
- Replaced plain-text HTML output with a structured report containing algorithm classifications, direction, rationale, references, Terrapin, PQC, banner, handshake, NVD and OSV sections.
- Added recursive NVD CPE AND/OR evaluation with three-valued logic; non-vulnerable CPE entries are contextual predicates, and unbounded wildcard CPE versions remain UNKNOWN.
- Added NVD result pagination so the configured page size is not treated as a total CVE cap; removed the 50-item OSV report truncation.
- Added OpenSSH for Windows banner recognition without inferring an installed package version.
- Applied project RSA/DH modulus thresholds: 1024-bit INSEGURO, 2048-bit DÉBIL, 3072-bit SEGURO, and 4096-bit RECOMENDADO. EC/EdDSA raw key lengths are not compared using these thresholds.
- Updated the SSH client identification string and vulnerability-provider User-Agent to use the package version.
- Preserved timestamped report naming, collision protection, JSON data, CLI options, and existing public function signatures.

## 0.2.0 — 2026-12-07

- Added RFC 4253 client-preference negotiation prediction from the server and auditor KEXINIT lists; explicitly marked as prediction, not handshake proof.
- Added optional unauthenticated SSH transport handshake through Paramiko (`pip install .[handshake]`).
- Added collection of server host-key algorithm, bit length and SHA-256 fingerprint when the optional handshake completes.
- Added negotiated cipher, MAC, compression and KEX metadata where exposed by Paramiko.
- Added direction-specific evaluation for client-to-server and server-to-client ciphers and MACs.
- Tightened KEXINIT parser validation for trailing fields.
- Added tests for negotiation prediction, malformed KEXINIT and missing optional dependency.
- Explicitly documents that host-key fingerprints are not validated against known_hosts and that PQC negotiation depends on the installed SSH library/backend.

## 0.1.0

- Initial experimental release: SSH identification and initial KEXINIT enumeration, baseline algorithm policy, NVD keyword enrichment and optional OSV package lookup.
