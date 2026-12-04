# Publish QuantumScan 0.1.0 on GitHub

1. From the project root, install `.[dev]`, run the full tests and verify the release archives. Generate the demo transcripts and HTML.

   ```powershell
   $ErrorActionPreference = 'Stop'
   $PSNativeCommandUseErrorActionPreference = $true
   python -m pip install -e '.[dev]'
   python -m pytest --cov=quantumscan
   .\scripts\verify_release.ps1
   .\scripts\make_demo_assets.ps1
   ```

2. In PowerShell 7.3 or newer, sign in to GitHub as `KreesM7`. Stage the source, public docs and synthetic demo assets. Inspect the staged paths. Study records, repository lists, labels and distributions stay outside the commit.

   ```powershell
   gh auth status
   if ((gh api user --jq .login) -ne 'KreesM7') { throw 'Select the KreesM7 account first.' }
   if (-not (Test-Path -LiteralPath .git)) { git init -b main }
   if ((git branch --show-current) -ne 'main') { throw 'Use the main checkout.' }
   git add -- .github .gitignore CHANGELOG.md LICENSE MANIFEST.in README.md SECURITY.md docs examples pyproject.toml scripts src tests
   git diff --cached --name-only
   git commit -m "Prepare QuantumScan 0.1.0 alpha"
   ```

3. Create the public repository if it does not yet exist. For an existing `KreesM7/QuantumScan`, use its checkout and configured origin. Verify the remote and push `main`.

   ```powershell
   if ('origin' -notin @(git remote)) {
       gh repo create QuantumScan --public --source . --remote origin
   }
   git remote get-url origin
   git push -u origin main
   ```

   If push protection flags a synthetic private-key fixture, inspect the flagged commit locally. Truncate any fake body to a marker-only fixture; the shipped demo already uses a marker without a body. Rescan the demo, update expected counts in tests if they changed, and correct the flagged commit before retrying. A genuine exposed credential requires private handling and rotation.

4. Check the pushed commit under **Actions**. Require successful **QuantumScan tests** and **QuantumScan SARIF** runs. Open **Security → Code scanning**, select QuantumScan and confirm that the demo alert resolves to the correct file and line. [Verification and troubleshooting](VERIFY_SARIF.md)
5. Capture the following images from the synthetic demo and the verified GitHub run. Commit the images and push them before tagging.

   | Filename | Capture |
   | --- | --- |
   | `docs/media/01-demo-findings.png` | Vulnerable demo severity counts and first migration actions. |
   | `docs/media/02-migration-report.png` | HTML severity dashboard and migration checklist. |
   | `docs/media/03-migrated-clean.png` | Clean summary and displayed exit code 0. |
   | `docs/media/04-github-code-scanning.png` | Ingested QuantumScan demo alert with the rule and highlighted source. |

   ```powershell
   git add -- docs/media/*.png
   git commit -m "Add verified release screenshots"
   git push origin main
   ```

6. After CI passes on the screenshot commit, rebuild and verify both distributions from that commit. Create the annotated tag, push it, and attach the exact wheel and sdist to a GitHub prerelease.

   ```powershell
   .\scripts\verify_release.ps1
   git tag -a v0.1.0 -m "QuantumScan 0.1.0 alpha"
   git push origin refs/tags/v0.1.0
   gh release create v0.1.0 .\dist\quantumscan-0.1.0-py3-none-any.whl .\dist\quantumscan-0.1.0.tar.gz --repo KreesM7/QuantumScan --verify-tag --prerelease --title "QuantumScan 0.1.0" --notes "Defensive crypto inventory and anonymized validation tooling."
   ```
