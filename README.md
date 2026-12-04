# QuantumScan

[![CI](https://github.com/KreesM7/QuantumScan/actions/workflows/ci.yml/badge.svg)](https://github.com/KreesM7/QuantumScan/actions/workflows/ci.yml)
[![SARIF](https://github.com/KreesM7/QuantumScan/actions/workflows/quantumscan-sarif.yml/badge.svg)](https://github.com/KreesM7/QuantumScan/actions/workflows/quantumscan-sarif.yml)

QuantumScan inventories cryptography in a checkout and observes one TLS endpoint at a time. It records the evidence behind each finding, assigns migration priorities, and exports reports for engineering teams, CI and cryptographic asset inventories.

## Install on Windows

Run these commands in the directory containing `pyproject.toml`. Python 3.11 or newer is required. Calling the virtual environment directly also works on machines where PowerShell activation scripts are disabled.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
$qs = ".\.venv\Scripts\quantumscan.exe"
& $qs version
```

On Linux and macOS use the corresponding `.venv/bin/python` and `.venv/bin/quantumscan` executables. The runtime dependencies are Typer, Rich, cryptography, PyYAML and Jinja2. The dev extra installs pytest, pytest-cov and the build frontend.

## 30-second quickstart

```powershell
& $qs scan examples/vulnerable_demo_app
& $qs scan examples/vulnerable_demo_app --format cbom -o inventory.cdx.json
& $qs scan examples/vulnerable_demo_app --format html -o migration.html
& $qs scan examples/vulnerable_demo_app/migrated --fail-on low
```

The demo contains synthetic call sites, declarations and a public certificate. Run QuantumScan against it directly. Installing the demo’s dependencies is unnecessary.

## Commands

| Command | Example and behavior |
| --- | --- |
| `scan <path>` | `quantumscan scan . --only code,certs,deps --exclude "vendor/"` scans a directory or one supported file. Repeat `--exclude` to add patterns. |
| `certs <path>` | `quantumscan certs examples/vulnerable_demo_app --format json` reports certificate identities, key types, signatures, validity dates and PQC verdicts. |
| `tls <host:port>` | `quantumscan tls 127.0.0.1:8443 --allow-private --timeout 2 --no-openssl` inspects an authorized local TLS service. Bracket literal IPv6 addresses. |
| `rules list` | `quantumscan rules list` enumerates packaged source rules and applicable languages. |
| `rules validate` | `quantumscan rules validate --file my-rules.yaml` validates an alternate catalogue. Local scans use the shipped catalogue. |
| `baseline create <path>` | `quantumscan baseline create . -o baseline.json` records known findings. Generate and compare from the same scan root. |
| `version` | `quantumscan version` reports the installed version. |

Use `--help` on any command. Scan commands accept `--quiet`, `--verbose` and `--no-color`. A format with no output file writes UTF-8 to stdout. A destination with no format selects JSON. The interactive console shows severity, file and line, followed by the ten highest-priority migration actions.

### Reports

| Format | Contents |
| --- | --- |
| `json` | Summary, sorted findings with evidence and score, and migration actions |
| `csv` | Spreadsheet-friendly findings |
| `cbom` | CycloneDX 1.6 components with deduplicated evidence occurrences |
| `sarif` | SARIF 2.1.0 rules, severity levels, fingerprints and source locations |
| `html` | Standalone report with severity counts, findings, and a printable migration checklist |

A cryptographic component in a CBOM can contain the following fields. The exported document also includes a serial number, tool metadata and timestamp.

```json
{
  "type": "cryptographic-asset",
  "name": "MD5",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": {"primitive": "hash"}
  },
  "evidence": {"occurrences": [{"location": "legacy.py", "line": 4}]}
}
```

Software dependencies use CycloneDX library components. Certificate records and TLS observations use the certificate and protocol property sets. See the [CycloneDX 1.6 JSON reference](https://cyclonedx.org/docs/1.6/json/).

## Risk and CI

Score = algorithm risk × sensitivity × exposure. Each factor ranges from 1 to 5. Sensitivity and exposure default to 3. Unscored inventory observations have severity Info. Scores below 12 are Low, 12–29 Medium, 30–59 High, and 60–125 Critical. MD5, DES and RC4 receive a Critical severity at any score. A score describes the configured priority for review, including cases where a hash is used for a non-security checksum.

At a confidentiality lifetime of 10 years or more, observed Shor-vulnerable encryption or key exchange rises one severity level. This accounts for traffic that could be collected now and decrypted later. A standalone signature or a key with unspecified usage keeps its ordinary severity. The numeric score remains available for auditing the adjustment.

```powershell
& $qs scan . --sensitivity 5 --exposure 4 --data-lifetime-years 15 --fail-on high
& $qs baseline create . -o baseline.json
& $qs scan . --baseline baseline.json --fail-on high --format sarif -o findings.sarif
```

By default, a successful scan exits 0 even when it reports findings. A finding at or above the requested threshold exits 1. A usage, parsing or runtime error exits 2. Ctrl+C during a scan exits 130. Generated reports are written before the threshold exit. Baselines contain SHA-256 fingerprints derived from the rule ID, relative path and normalized evidence digest. Moving a finding to another line preserves its identity. Identical evidence repeated in the same file shares a baseline entry.

An optional `.quantumscan.yaml` at the scan root sets defaults. For a single-file scan, place it beside that file. Command-line values override file defaults. Matching path policies apply in order, with later entries overriding only the fields they specify.

```yaml
sensitivity: 3
exposure: 2
data_lifetime_years: 5
overrides:
  - path: "payments/**"
    sensitivity: 5
    data_lifetime_years: 15
  - path: "payments/public/**"
    exposure: 5
```

The release workflow scans from the checkout root on pushes to `main`, pull requests and Mondays at 07:17 UTC. Results use the `quantumscan` category. [SARIF workflow](.github/workflows/quantumscan-sarif.yml) · [Verify alerts on GitHub](docs/VERIFY_SARIF.md)

## Limitations

- Regex-based source rules inspect supported text files line by line and use language-aware comment handling. Dynamically constructed calls, aliases, generated code and calls split across lines can escape detection. Binary analysis and runtime data-flow analysis are outside the scanner’s scope.
- Inputs are capped at 2 MiB. Directory discovery skips symbolic links, Windows reparse points, VCS internals, common build trees and virtual environments. Nested `.gitignore` files support basename and path globs, directory exclusions, `**`, and ordered negation. An excluded directory is pruned before reading its children. Command-line exclusions have highest precedence.
- Certificate files support PEM bundles, DER and passwordless PKCS#12. Password-protected and malformed certificates are skipped. Results describe presented certificates and their dates. Trust validation requires a separate PKI check.
- Manifest scans read declarations directly. They do not resolve dependency graphs, download packages, execute builds or determine the version of an OpenSSL library linked at runtime. The version floors in the table below are project policy.
- The TLS command resolves once and pins an address. It makes one ordinary handshake and up to four single-version probes, stopping at the first successful pinned version. A client-side policy or network failure can leave lower versions inconclusive. Per-probe outcomes and the lowest observed version appear together in the report. The operating system controls DNS resolution time.
- The Python ssl interface used here does not expose the negotiated group. An available OpenSSL 3.5+ executable from the system PATH can enrich this field with one **separate** handshake. Use `--no-openssl` to disable enrichment. Different connections can negotiate different parameters. An unavailable result is explicitly reported as unknown. Certificates are collected even for expired or self-signed services.
- Private-key markers produce redacted evidence. Code snippets are synthesized from recognized evidence. An inventory still reveals filenames, endpoint identities and public certificate metadata.

## Dependency policy

| Declaration | Review criterion |
| --- | --- |
| PyCrypto, compatible forks, M2Crypto | Legacy implementation or API review. Maintained forks have a distinct review reason. |
| pyOpenSSL | Declaration pins or constrains the version below 23.0. |
| node-forge, crypto-js | Review legacy primitives and migrate supported uses to platform APIs. |
| Bouncy Castle Java | Recognized standard artifacts pinned or constrained below 1.78.1. |
| OpenSSL | Recognized manifest declaration pinned or constrained below 3.0. |

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest --cov=quantumscan
```

Tests generate their own certificate material. Endpoint tests use a loopback server, and OpenSSL enrichment tests use controlled responses. The suite can run offline after installation.

## Release verification

The changelog, private reporting policy and publication instructions accompany the release. [Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) · [GitHub release](docs/PUBLISH.md) · [Optional PyPI release](docs/PYPI.md)

Run `.\scripts\verify_release.ps1` from PowerShell. It builds a wheel and sdist, installs each separately, checks the installed CLI and package data, and exercises both demos. The verified archives are copied to `dist/`.

## Screenshot checklist

Run `.\scripts\make_demo_assets.ps1` from PowerShell to save the console transcripts and HTML under `docs/media/`. Capture the screenshots manually.

Use these filenames for captures of the synthetic demo and the corresponding GitHub run.

- [ ] `docs/media/01-demo-findings.png` — console counts and migration priorities for the vulnerable demo.
- [ ] `docs/media/02-migration-report.png` — severity counts and first actions in the HTML report.
- [ ] `docs/media/03-migrated-clean.png` — migrated demo summary and the displayed exit code 0.
- [ ] `docs/media/04-github-code-scanning.png` — an ingested QuantumScan alert showing the demo file and rule.

### Demo GIF script

Record a PowerShell window from the project root. Save the recording as `docs/media/quantumscan-demo.gif`. Pause briefly after each result so the counts and exit codes are legible.

```powershell
$qs = ".\.venv\Scripts\quantumscan.exe"
& $qs version
& $qs scan examples/vulnerable_demo_app --fail-on high
"Vulnerable demo exit code: $LASTEXITCODE"
& $qs scan examples/vulnerable_demo_app --format html -o migration.html
Invoke-Item .\migration.html
# Show the migration checklist, then return to PowerShell.
& $qs scan examples/vulnerable_demo_app/migrated --fail-on low
"Migrated demo exit code: $LASTEXITCODE"
```

## Real-world results

The published demo counts describe synthetic examples. Field measurements require a completed repository scan and human-labeled review sample.

## Reproduce the study

From the project root with the development environment active, place up to 100 input lines in the private `repos.txt` file. Use one authorized public GitHub HTTPS repository URL per line. Blank lines and lines beginning with `#` are ignored. Record your selection criteria privately before starting.

```powershell
python -m scripts.bulk_scan
python -m scripts.fp_sample sample --size 100 --seed 1337 --per-rule-cap 8
# Review the rows in out/labels.csv and fill only the label column.
python -m scripts.fp_sample score
```

- The CLI is invoked on shallow default-branch clones. Each working tree is deleted after inspection. Trees larger than 300 decimal MB are skipped, and three consecutive failures stop the run. Use `--resume` to process unattempted inputs. Completed attempts keep their original status. A fresh directory starts a new salt and study.
- Private records contain rule IDs, canonical evidence and directory classes. Inspect authorized source privately when the redacted evidence is insufficient. Label genuine detections `TP`, incorrect matches `FP`, and confirmed test, demo or vendor fixtures `TEST_FIXTURE`. A directory name alone does not establish a fixture.
- Local JSON reports include `summary.files_scanned`, the number of files processed across the selected scanners. A non-empty directory with zero processed files produces a warning on stderr. The study counts that repository as skipped. Start a fresh work directory for studies created before file counts were recorded.
- Public aggregate counts include zero-finding repositories with at least one scanned file. Prevalence uses successfully scanned repositories, counts each repository once per group, and uses production paths except for the explicitly labeled likely-fixture marker row. Median and nearest-rank p90 include production zeroes. Language mix counts repositories with each observed file extension.
- The dependency prevalence group covers PyCrypto, discontinued CryptoJS and version declarations the scanner flags as obsolete. API-review findings for maintained libraries stay in the overall findings counts.
- Precision is measured on the stratified, production-first sample. The report gives both fixture treatments. Per-rule `n` counts TP and FP labels. A rule is marked `tune` when at least five eligible labels yield precision below 0.70. Keep the input list, state, label sheet and per-repository records private.

## Ethics

QuantumScan is for defensive use only. Scan only source trees and endpoints you own or have permission to inventory. Use the evidence to plan library updates, certificate reissuance and protocol changes with application owners.

## Roadmap

Potential extensions include lockfile resolution, additional language parsers and explicit hybrid certificate profiles.

## Source rule catalogue

| Rule | Algorithm | Category | Base severity | Languages |
| --- | --- | --- | --- | --- |
| `PY-RSA-KEY` | RSA | public-key | High | python |
| `PY-RSA-OAEP` | RSA | encryption | High | python |
| `PY-RSA-SIGN` | RSA | signature | High | python |
| `PY-DSA` | DSA | signature | High | python |
| `PY-DH` | DH | key-exchange | High | python |
| `PY-EC` | EC | public-key | High | python |
| `PY-ECDSA` | ECDSA | signature | High | python |
| `PY-ECDH` | ECDH | key-exchange | High | python |
| `PY-EDDSA` | EdDSA | signature | High | python |
| `PY-X25519` | X25519 | key-exchange | High | python |
| `PY-MD5` | MD5 | hash | Critical | python |
| `PY-SHA1` | SHA-1 | hash | High | python |
| `PY-DES` | DES | encryption | Critical | python |
| `PY-DES3` | 3DES | encryption | High | python |
| `PY-ARC4` | RC4 | encryption | Critical | python |
| `PY-ECB` | ECB | cipher-mode | High | python |
| `PY-AES128` | AES-128 | encryption | Low | python |
| `PY-PROTOCOL-TLSV1` | TLS 1.0 | protocol | High | python |
| `PY-PROTOCOL-TLSV1_1` | TLS 1.1 | protocol | High | python |
| `PY-PROTOCOL-SSLV3` | SSLv3 | protocol | Critical | python |
| `PY-VERIFY-OFF` | TLS peer verification | tls-configuration | High | python |
| `PY-CERT-NONE` | TLS peer verification | tls-configuration | High | python |
| `JAVA-KEY-RSA` | RSA | public-key | High | java |
| `JAVA-KEY-DSA` | DSA | signature | High | java |
| `JAVA-KEY-DH` | DH | key-exchange | High | java |
| `JAVA-KEY-EC` | EC | public-key | High | java |
| `JAVA-KEY-ED25519` | EdDSA | signature | High | java |
| `JAVA-KEY-X25519` | X25519 | key-exchange | High | java |
| `JAVA-CIPHER-RSA` | RSA | encryption | High | java |
| `JAVA-CIPHER-DES` | DES | encryption | Critical | java |
| `JAVA-CIPHER-DESEDE` | 3DES | encryption | High | java |
| `JAVA-CIPHER-RC4` | RC4 | encryption | Critical | java |
| `JAVA-ECB` | ECB | cipher-mode | High | java |
| `JAVA-ECDH` | ECDH | key-exchange | High | java |
| `JAVA-ECDSA` | ECDSA | signature | High | java |
| `JAVA-DIGEST-MD5` | MD5 | hash | Critical | java |
| `JAVA-DIGEST-SHA-1` | SHA-1 | hash | High | java |
| `GO-RSA-GENERATEKEY` | RSA | public-key | High | go |
| `GO-DSA-GENERATEKEY` | DSA | signature | High | go |
| `GO-ECDSA-GENERATEKEY` | ECDSA | signature | High | go |
| `GO-ECDH-P256` | ECDH | key-exchange | High | go |
| `GO-ECDH-X25519` | X25519 | key-exchange | High | go |
| `GO-ED25519-GENERATEKEY` | EdDSA | signature | High | go |
| `GO-MD5-NEW` | MD5 | hash | Critical | go |
| `GO-SHA1-NEW` | SHA-1 | hash | High | go |
| `GO-RC4-NEWCIPHER` | RC4 | encryption | Critical | go |
| `GO-DES-NEWCIPHER` | DES | encryption | Critical | go |
| `GO-DES-NEWTRIPLEDESCIPHER` | 3DES | encryption | High | go |
| `GO-RSA-OAEP` | RSA | encryption | High | go |
| `GO-CERT-VERIFY-OFF` | TLS peer verification | tls-configuration | High | go |
| `NODE-KEY-RSA` | RSA | public-key | High | javascript, typescript |
| `NODE-KEY-DSA` | DSA | signature | High | javascript, typescript |
| `NODE-KEY-DH` | DH | key-exchange | High | javascript, typescript |
| `NODE-KEY-EC` | EC | public-key | High | javascript, typescript |
| `NODE-KEY-ED25519` | EdDSA | signature | High | javascript, typescript |
| `NODE-KEY-X25519` | X25519 | key-exchange | High | javascript, typescript |
| `NODE-ECDH` | ECDH | key-exchange | High | javascript, typescript |
| `NODE-DH` | DH | key-exchange | High | javascript, typescript |
| `NODE-HASH-MD5` | MD5 | hash | Critical | javascript, typescript |
| `NODE-HASH-SHA1` | SHA-1 | hash | High | javascript, typescript |
| `NODE-AES128` | AES-128 | encryption | Low | javascript, typescript |
| `NET-RSA` | RSA | public-key | High | csharp |
| `NET-DSA` | DSA | signature | High | csharp |
| `NET-ECDSA` | ECDSA | signature | High | csharp |
| `NET-ECDIFFIEHELLMAN` | ECDH | key-exchange | High | csharp |
| `NET-DES` | DES | encryption | Critical | csharp |
| `NET-TRIPLEDES` | 3DES | encryption | High | csharp |
| `NET-MD5` | MD5 | hash | Critical | csharp |
| `NET-SHA1` | SHA-1 | hash | High | csharp |
| `NET-ECB` | ECB | cipher-mode | High | csharp |
| `C-RSA_GENERATE_KEY_EX` | RSA | public-key | High | c, cpp |
| `C-EVP_PKEY_NEW_RAW_PRIVATE_KEY_EX-X25519` | X25519 | key-exchange | High | c, cpp |
| `C-ECDSA_SIGN` | ECDSA | signature | High | c, cpp |
| `C-ECDH_COMPUTE_KEY` | ECDH | key-exchange | High | c, cpp |
| `C-DH_COMPUTE_KEY` | DH | key-exchange | High | c, cpp |
| `C-DSA_SIGN` | DSA | signature | High | c, cpp |
| `C-EVP_MD5` | MD5 | hash | Critical | c, cpp |
| `C-EVP_SHA1` | SHA-1 | hash | High | c, cpp |
| `C-EVP_DES_CBC` | DES | encryption | Critical | c, cpp |
| `C-EVP_DES_EDE3_CBC` | 3DES | encryption | High | c, cpp |
| `C-EVP_RC4` | RC4 | encryption | Critical | c, cpp |
| `C-EVP_AES_128_GCM` | AES-128 | encryption | Low | c, cpp |
| `OPENSSL-GEN-RSA` | RSA | public-key | High | all |
| `OPENSSL-GEN-DSA` | DSA | signature | High | all |
| `OPENSSL-GEN-DH` | DH | key-exchange | High | all |
| `OPENSSL-GEN-EC` | EC | public-key | High | all |
| `OPENSSL-GEN-ED25519` | EdDSA | signature | High | all |
| `OPENSSL-GEN-X25519` | X25519 | key-exchange | High | all |
| `OPENSSL-GENRSA` | RSA | public-key | High | all |
| `SSH-KEYGEN-RSA` | RSA | public-key | High | all |
| `CFG-TLSV1` | TLS 1.0 | protocol | High | yaml, json, properties, conf, terraform |
| `CFG-TLSV1-1` | TLS 1.1 | protocol | High | yaml, json, properties, conf, terraform |
| `CFG-SSLV3` | SSLv3 | protocol | Critical | yaml, json, properties, conf, terraform |
| `RUBY-OPENSSL-RSA` | RSA | public-key | High | ruby |
| `PHP-MD5` | MD5 | hash | Critical | php |
| `SEC-PRIVATE-KEY` | Private key | secret | Critical | all |
| `GO-IMPORT-RSA` | RSA | public-key | High | go |
| `GO-IMPORT-DSA` | DSA | signature | High | go |
| `GO-IMPORT-ECDSA` | ECDSA | signature | High | go |
| `GO-IMPORT-ECDH` | ECDH | key-exchange | High | go |
| `GO-IMPORT-ED25519` | EdDSA | signature | High | go |
| `GO-IMPORT-MD5` | MD5 | hash | Critical | go |
| `GO-IMPORT-SHA1` | SHA-1 | hash | High | go |
| `GO-IMPORT-DES` | DES | encryption | Critical | go |
| `GO-IMPORT-RC4` | RC4 | encryption | Critical | go |
