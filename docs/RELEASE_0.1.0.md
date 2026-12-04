# QuantumScan 0.1.0 release evidence

The full Windows Python 3.12 suite passed all 261 tests in one run, including the loopback TLS server and Windows junction tests. Statement coverage was 1,413 of 1,487 statements (95.02%).

| Module under `quantumscan` | Statements | Missed | Coverage |
| --- | ---: | ---: | ---: |
| `__init__` | 1 | 0 | 100% |
| `cli` | 204 | 11 | 95% |
| `inventory` | 149 | 11 | 93% |
| `models` | 36 | 0 | 100% |
| `report.__init__` | 34 | 0 | 100% |
| `report.cbom` | 81 | 0 | 100% |
| `report.csv_out` | 21 | 0 | 100% |
| `report.html` | 7 | 0 | 100% |
| `report.sarif` | 19 | 0 | 100% |
| `risk` | 27 | 0 | 100% |
| `scanners.__init__` | 0 | 0 | 100% |
| `scanners.cert_scanner` | 117 | 11 | 91% |
| `scanners.code_scanner` | 264 | 9 | 97% |
| `scanners.dependency_scanner` | 194 | 5 | 97% |
| `scanners.tls_scanner` | 161 | 4 | 98% |
| `utils` | 172 | 23 | 87% |
| **Total** | **1,487** | **74** | **95.02%** |

## LinkedIn post

Where should a team start a post-quantum migration? I built QuantumScan to answer that question with a file, a line number, and a reason to act. Its Python CLI inventories cryptography in code, dependencies, certificates, and TLS endpoints. The demo flags 20 issues, then shows how the migrated version clears the same CI gate. Teams can export a CycloneDX cryptographic bill of materials, review an HTML migration checklist, or send SARIF findings to GitHub. For the 0.1.0 alpha, 261 tests pass with 95.02% statement coverage.

## Résumé bullet

- Built a Python cryptographic inventory CLI with 105 detection rules, CycloneDX and SARIF exports, and risk-based CI gates. Verified it with 261 tests and 95.02% statement coverage.
