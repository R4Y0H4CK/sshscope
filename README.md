# SSHScope - SSH Cryptographic Assessment, CVE Intelligence & Post-Quantum Readiness




<p align="center">
  <img src="docs/images/project-banner.png"
       alt="sshscope - SSH Cryptographic Security"
       width="100%">
</p>

SSHScope is an open-source Python tool for remote SSH security auditing. It evaluates SSH cryptographic configurations, identifies weak algorithms, assesses CVE applicability using available NVD and OSV evidence, detects Terrapin-related security indicators, and evaluates post-quantum readiness.

Unlike traditional port and service discovery workflows, it focuses on the security posture of the SSH protocol itself - without requiring Nmap, SSH credentials, or remote command execution.

## Version

**Current release: 1.0.1**

## Key Features

### Remote SSH discovery

- Retrieves and parses the SSH identification banner.
- Handles SSH pre-banner messages.
- Performs initial SSH protocol identification and KEXINIT enumeration.
- Supports non-standard SSH ports.
- Does not require Nmap, NSE, or external SSH scanning binaries.

### Cryptographic assessment

- Enumerates key-exchange (KEX) algorithms.
- Identifies server host-key algorithm names.
- Evaluates encryption algorithms and MACs.
- Assesses compression algorithms independently in both traffic directions.
- Classifies findings using five internal security levels:
  - `RECOMMENDED`
  - `SECURE`
  - `WEAK`
  - `INSECURE`
  - `REVIEW`
- Provides explanations and security recommendations for identified algorithms.

### Post-quantum readiness

- Identifies supported hybrid post-quantum key-exchange algorithms.
- Recognizes ML-KEM/X25519 and SNTRUP761/X25519 families.
- Detects the OpenSSH 10.6 hybrid host-signature algorithm `ssh-mldsa44-ed25519` from the server's KEXINIT host-key algorithm list.
- Separately reports hybrid PQC host-identity advertisement, classical fallback algorithms, and unverified/experimental identifiers.
- Distinguishes advertised capabilities from algorithms actually negotiated or used.
- Does not label the ML-DSA-44 + Ed25519 hybrid signature as fully post-quantum identity because it retains a classical Ed25519 component.
- Keeps the experimental `@openssh.com`-suffixed identifier and unstandardized ML-DSA host-key names in `REVIEW`.

### SSH protocol security

- Evaluates Terrapin-relevant advertised cipher and MAC combinations.
- Identifies Strict KEX extension markers.
- Reports potential protocol-level weaknesses without claiming exploitability from enumeration alone.
- Predicts algorithm selection according to the auditor's configured client preferences.

### Optional handshake verification

With the optional Paramiko dependency, the auditor can attempt a completed unauthenticated SSH transport handshake to collect additional information, including:

- Negotiated algorithms, when exposed by the SSH library.
- Server host-key information.
- Host-key size, when available.
- SHA-256 host-key fingerprint.

This operation does not authenticate a user or execute remote commands.

### CVE intelligence

- Retrieves vulnerability records from the NVD.
- Evaluates applicable product and version information using available CPE configurations.
- Supports recursive NVD configuration evaluation, including logical AND/OR conditions.
- Distinguishes likely affected, potentially affected, likely not affected, and unknown results.
- Supports optional OSV enrichment when exact package coordinates and version information are supplied.

CVE severity and CVE applicability are evaluated separately. A CVSS score does not prove that a remote host is affected or exploitable.

### Reporting

- Human-readable console output.
- Structured JSON reports.
- Standalone HTML reports.
- Timestamped report filenames.
- Separate algorithm findings, applicability information, and assessment limitations.

### Internationalization

The command-line interface and generated reports support:

- English (`en`) - default language.
- Spanish (`es`) - optional language selection.
- Portuguese (pt) - optional language selection.

Technical identifiers, algorithm names, CVE identifiers, and internal classification values remain consistent across languages.

## Requirements

- Python 3.10 or newer.
- Network connectivity to the authorized SSH target.
- Internet access only when explicitly installing or updating the local vulnerability database.
- Optional Paramiko dependency for completed SSH handshake verification.

Nmap is not required.

## Installation

Clone the repository:

```bash
git clone https://github.com/R4Y0H4CK/sshscope.git
cd sshscope
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Upgrade pip and install the project:

```bash
python -m pip install --upgrade pip
python -m pip install .
```

### Optional dependencies

For completed SSH handshake verification:

```bash
python -m pip install '.[handshake]'
```

For development and testing:

```bash
python -m pip install '.[dev]'
```

## Local SSH Vulnerability Database

SSHScope 1.0.1 maintains a local SQLite cache containing SSH-related vulnerability records from NVD and OSV. The database is stored outside the source tree:

- Linux: `~/.local/share/sshscope/vulnerabilities.sqlite3`
- Windows: `%LOCALAPPDATA%\\SSHScope\\vulnerabilities.sqlite3`
- Override: `SSH_SCOPE_DATA_DIR`

Database installation is explicit and separate from package installation. `python -m pip install .` installs only the SSHScope program; it does not create, download, or initialize vulnerability databases. Initialize the local SQLite database only when requested:

```bash
sshscope --install dbs
```

The command creates the SQLite schema and imports the SSH-focused NVD and OSV records. Each source has independent synchronization state and commits; if one provider fails, successfully committed data from the other source is retained. Re-running the command resumes missing source initialization and incrementally refreshes sources that already have a synchronization cursor.

During this process, SSHScope downloads, extracts, and processes vulnerability records, It may take more than 8 minutes. Temporary periods without console output do not necessarily indicate an error. Allow the operation to finish.

Normal scans use only the local cache and never contact NVD or OSV. If the database is missing or incomplete, SSHScope stops before probing and tells the operator to run `sshscope --install dbs`:

```bash
sshscope --target 192.0.2.10
sshscope --targetlist targets.txt
```

Update the local databases when the analyst chooses (for example, daily, weekly, or monthly):

```bash
sshscope --updateDBs
```

The updater checks NVD's modified-CVE API and OSV's `modified_id.csv` index. New and modified records are imported with source-specific identifiers and synchronization state. A failed source update does not advance that source's synchronization cursor.

NVD API access works without a key, using the conservative request interval recommended by NVD. To reduce synchronization time, the analyst may set a personal NVD API key before initialization or refresh:

```bash
export NVD_API_KEY="your-personal-nvd-api-key"
```

Do not commit or share the key. SSHScope reads it from the environment and does not store it in SQLite.

**OSV initial-import scope:** OSV does not expose an unversioned API operation that enumerates every advisory for an arbitrary package. The initial importer therefore downloads the selected ecosystem archives, filters them locally against SSH implementation/package names, and stores only matching SSH advisories in SQLite. This means the local database is SSH-focused, but the initial OSV network transfer is larger than the final local database. Subsequent OSV updates use the incremental modified-record index and fetch only changed records from the selected ecosystems.

The OSV package cache covers known SSH implementation packages, including OpenSSH, Dropbear, libssh/libssh2, Paramiko, AsyncSSH, PuTTY-related packages and selected language SSH libraries. This package catalogue is explicit and should be extended when new implementations are adopted. It is not a claim that every advisory mentioning SSH is relevant.

The local OSV result distinguishes exact affected versions explicitly listed by OSV from range-based candidates that require ecosystem-specific version validation. NVD applicability continues to use the existing recursive CPE assessment logic. Neither source alone proves remote exploitability or vendor patch state.

## Usage

Only assess systems for which you have explicit authorization.

### Basic remote assessment

```bash
sshscope --target 192.0.2.10
```

### Assess multiple SSH targets

Create a UTF-8 text file with one hostname or IP address per line. Blank lines and `#` comments are ignored; duplicate targets are removed.

```text
192.0.2.10
192.0.2.11
server.example.org
# production SSH fleet
10.0.0.25
```

Run the batch:

```bash
sshscope --targetlist targets.txt
```

The local vulnerability database is checked once before the batch and reused for every target. A batch scan never initializes or updates the database. Each target retains its own report.

### Specify a custom SSH port

```bash
sshscope --target 192.0.2.10 --port 2222
```

### Generate JSON and HTML reports

```bash
sshscope --target 192.0.2.10 --format all
```

### Verify the SSH handshake

```bash
sshscope --target server.example.org --verify-handshake
```

### Skip local CVE enrichment

```bash
sshscope --target 192.0.2.10 --no-cve
```

### Select the report language

English:

```bash
sshscope --target 192.0.2.10 --lang en
```

Spanish:

```bash
sshscope --target 192.0.2.10 --lang es
```
Portuguese:

```bash
sshscope --target 192.0.2.10 --lang pt
```

### Customize the connection timeout

```bash
sshscope --target 192.0.2.10 --timeout 10
```

### Specify an output directory

```bash
sshscope --target 192.0.2.10 --output reports/
```

### Optional OSV package enrichment

When exact package information is available through an authorized administrative channel, it can be supplied explicitly:

```bash
sshscope --target 192.0.2.10 \
  --package openssh-server \
  --ecosystem Debian \
  --package-version '1:10.3p1-4'
```

The package version must represent verified package metadata. It must not be inferred from the SSH banner.

Consult the command help for all available options:

```bash
sshscope --help
```
## Screenshots

### Console assessment

![Console assessment](docs/images/terminal-scan.png)

### HTML security report

![HTML report1](docs/images/sshscope-html-report-1.png)

![HTML report2](docs/images/sshscope-html-report-2.png)

## CVE Applicability and Detection Limitations

Remote SSH assessments normally do not have access to the target operating system's installed packages, security update history, or vendor-specific patch state.

For this reason, the auditor uses the SSH banner and available vulnerability database information as remote evidence.

The following applicability states are used:

| State                 | Meaning                                                                                                     |
| --------------------- | ----------------------------------------------------------------------------------------------------------- |
| `LIKELY_AFFECTED`     | The detected upstream version falls within a matching affected range, without an identified vendor hint.    |
| `POTENTIAL`           | Version evidence suggests applicability, but vendor packaging or backported fixes cannot be verified.       |
| `LIKELY_NOT_AFFECTED` | The detected upstream version falls outside the matching affected range.                                    |
| `UNKNOWN`             | Product identification, CPE information, or version conditions are insufficient to determine applicability. |

Important considerations:

- SSH banners can be modified, masked, or inaccurate.
- Vendor distributions may backport security fixes without changing the upstream version.
- A vendor identifier in a banner does not establish the exact operating-system release or installed package version.
- NVD CPE information describes product applicability; it does not replace vendor security advisories.
- CVSS severity indicates vulnerability severity, not proof of remote exploitability.
- Weak cryptographic algorithms are reported independently and do not automatically imply a CVE.

The assessment should therefore be interpreted as a remote security posture evaluation, not as a definitive verification of the target's installed software or patch state.

## Security Model and Scope

The initial assessment is designed to be non-authenticated and minimally intrusive.

The tool does not perform:

- SSH password or credential attempts.
- Brute-force attacks.
- Remote command execution.
- Privilege escalation.
- Port scanning or network discovery.
- Denial-of-service testing.
- Nmap or NSE execution.

The initial probe reads the SSH identification string and the server's initial plaintext KEXINIT message.

Optional handshake verification completes the unauthenticated SSH transport negotiation but does not authenticate a user.

The tool applies bounded input and network handling, including identification-line limits, SSH packet-size limits, socket timeouts, and response-size limits for vulnerability providers.

## Project Structure

```text
sshscope/
├── docs/
│   └── images/
│       ├── project-banner.png
│       ├── terminal-scan.png
│       ├── sshscope-html-report-1.png
│       └── sshscope-html-report-2.png
├── sshscope/
│   ├── __init__.py
│   ├── cli.py
│   ├── sshprobe.py
│   ├── handshake.py
│   ├── banner.py
│   ├── policy.py
│   ├── algorithm_db.py
│   ├── cve.py
│   ├── report.py
│   ├── i18n.py
│   └── vuln_db.py
├── tests/
│   ├── test_algorithm_db.py
│   ├── test_banner.py
│   ├── test_cve_applicability.py
│   ├── test_cve_cvss.py
│   ├── test_handshake.py
│   ├── test_i18n.py
│   ├── test_policy.py
│   ├── test_report_output.py
│   ├── test_sshprobe.py
│   └── test_vuln_db.py
├── .gitignore
├── CHANGELOG.md
├── SECURITY_AUDIT.md
├── README.md
├── LICENSE
└── pyproject.toml
```

## Development and Testing

Install development dependencies:

```bash
python -m pip install '.[dev,handshake]'
```

Compile the source and tests:

```bash
python -m compileall -q sshscope tests
```

Run the test suite:

```bash
python -m pytest -q
```

Check whitespace and patch formatting:

```bash
git diff --check
```

## Data Sources and Technical References

- [NIST National Vulnerability Database (NVD)](https://nvd.nist.gov/)
- [NVD CPE Dictionary](https://nvd.nist.gov/products/cpe)
- [Open Source Vulnerabilities (OSV)](https://osv.dev/)
- [RFC 4253 — SSH Transport Layer Protocol](https://www.rfc-editor.org/rfc/rfc4253)
- [RFC 8308 — Extension Negotiation in SSH](https://www.rfc-editor.org/rfc/rfc8308)
- [NIST FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism](https://csrc.nist.gov/pubs/fips/203/final)
- [Paramiko Documentation](https://www.paramiko.org/)

## License

This project is distributed under the MIT License. See [LICENSE](LICENSE) for details.

## Responsible Use

This tool is intended for authorized security assessments, defensive security operations, research, and SSH configuration analysis.

Users are responsible for obtaining appropriate authorization before assessing any remote system.

⭐ If you find SSHScope useful, consider giving it a star on GitHub. Your support helps the project grow!
