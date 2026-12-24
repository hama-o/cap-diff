# cap-diff

**Local, zero-exec capability diff for npm package updates.**  
Stop digging through 5,000-line minified Dependabot diffs. `cap-diff` compares `oldVersion` vs. `newVersion` in memory, surfaces only the **newly introduced capabilities** with explainable evidence and code snippets, and outputs terminal reports, PR Markdown, or SARIF 2.1.0 for GitHub Code Scanning.

---

## Why `cap-diff`?

Instead of flagging every capability a package already had, `cap-diff` focuses on the **behavioral delta** between versions:

```text
Capabilities(newVersion) - Capabilities(oldVersion)
```

* **Zero execution:** Fetches tarballs directly from `registry.npmjs.org`, verifies `dist.integrity` (SRI), and extracts strictly in memory — never runs `npm install` or package scripts.
* **Explainable reports:** Every alert answers *what changed*, *where* (with the exact source line), and *why it matters*, with correlated signals (e.g. new env var access + new network activity).
* **Fail-closed for CI:** Audits both **updated** and **newly added** packages in `package-lock.json`, reports unparsed/skipped files instead of silently calling them clean, and fails closed on download or integrity errors.
* **Minimal footprint:** Only 3 runtime dependencies (`acorn`, `acorn-walk`, `tar-stream`) so the auditor itself is easy to inspect.

---

## Quick Start

Compare two npm package versions directly:

```bash
npx cap-diff chalk@5.3.0 chalk@5.4.0
```

```text
cap-diff Security Report
Target: chalk@5.3.0 -> chalk@5.4.0 (npm)

Clean: 0 new capabilities introduced.
```

Compare an update that introduced a new network capability:

```bash
npx cap-diff axios@1.6.0 axios@1.7.0
```

```text
cap-diff Security Report
Target: axios@1.6.0 -> axios@1.7.0 (npm)

NEW CAPABILITIES
  [HIGH] Outbound fetch() request — fetch() outbound request
    dist/browser/axios.cjs:2828
    > let response = await fetch(request);
    Why flagged: Introduces an outbound HTTP/HTTPS request using the global fetch API.
    Evidence: Not present in the previous version. Detected 7 time(s) across 7 file(s).

Verdict: 1 new capability signal(s) (CRITICAL: 0, HIGH: 1, MED: 0, LOW: 0). Exit code: 1
Note: Static analysis indicator, not proof of malicious behavior.
```

Audit **all updated and newly added packages** in `package-lock.json` against `origin/main`:

```bash
npx cap-diff --lockfile --base origin/main
```

Export **SARIF 2.1.0** for GitHub Code Scanning:

```bash
npx cap-diff --lockfile --base origin/main --sarif > cap-diff.sarif
```

---

## What It Detects

| Category | Severity | Signals Detected via AST & Package Metadata |
| :--- | :---: | :--- |
| **Lifecycle Hooks** | `CRITICAL` | Added or modified `preinstall`, `install`, `postinstall`, `prepare`, etc. |
| **Shell Execution** | `CRITICAL` | New `child_process` or `worker_threads` imports (including `'child_' + 'process'` folding) |
| **Dynamic Execution** | `CRITICAL` | `eval()`, `new Function()`, `vm`, `global['ev' + 'al']` evasion |
| **Dynamic Imports** | `HIGH` | Non-static `require(expr)` or `import(expr)` |
| **Network** | `HIGH` | `http`, `https`, `net`, `tls`, `dns`, `fetch()`, `WebSocket`, new outbound hosts |
| **Secrets & Env** | `HIGH` | Individual `process.env.<KEY>` reads (not masked by existing env vars), dynamic `process.env[k]`, bulk `process.env`, and sensitive paths (`.ssh`, `.aws`, `.npmrc`, `.env`) |
| **Native / Binaries** | `HIGH` | Newly added `.node`, `.wasm`, `.exe`, `.dll`, `.sh`, `.ps1` artifacts |
| **New Dependencies** | `MEDIUM` | Newly injected `dependencies` / `optionalDependencies` (`event-stream` pattern) |
| **Obfuscation** | `MEDIUM` | High-entropy string blobs and `Buffer.from(..., 'base64' \| 'hex')` payloads |
| **Filesystem** | `MEDIUM` | New `fs` / `fs/promises` imports |

---

## GitHub Actions Integration

Drop `.github/workflows/cap-diff.yml` into your repository to audit every `package-lock.json` PR, post a collapsible PR comment, and upload SARIF results to **GitHub Code Scanning**:

```yaml
name: Dependency Capability Diff

on:
  pull_request:
    paths:
      - 'package-lock.json'

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  cap-diff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: actions/setup-node@v4
        with:
          node-version: '20'

      - name: Run cap-diff (single pass for Markdown + SARIF)
        id: capdiff
        continue-on-error: true
        run: |
          npx --yes cap-diff --lockfile --base origin/${{ github.base_ref }} \
            --markdown-out cap-diff-report.md \
            --sarif-out cap-diff.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && hashFiles('cap-diff.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: cap-diff.sarif

      - name: Comment PR
        if: always() && hashFiles('cap-diff-report.md') != ''
        uses: actions/github-script@v7
        with:
          script: |
            const fs = require('fs');
            await github.rest.issues.createComment({
              issue_number: context.issue.number,
              owner: context.repo.owner,
              repo: context.repo.repo,
              body: fs.readFileSync('cap-diff-report.md', 'utf8')
            });

      - name: Enforce security gate
        if: steps.capdiff.outcome != 'success'
        run: exit 1
```

---

## CLI Options

| Flag | Description |
| :--- | :--- |
| `--lockfile [old new]` | Audit all updated & newly added packages in `package-lock.json` (vs git or two lockfile paths) |
| `--base <ref>` | Git ref to diff lockfile against (default: `HEAD`) |
| `--file <path>` | Path to lockfile (default: `package-lock.json`) |
| `--markdown` | Output GitHub PR-ready Markdown report |
| `--sarif` | Output SARIF 2.1.0 JSON for GitHub Code Scanning |
| `--json` | Output machine-readable JSON |
| `--strict` | Exit with code `1` on `MEDIUM` signals as well (default: `CRITICAL` / `HIGH`) |
| `--allow-errors` | Do not fail CI if a package fails to fetch or verify (default: fail-closed with exit code `2`) |

---

## Security Hardening

* **SRI Integrity Verification:** Verifies `dist.integrity` (`sha512`/`sha256`/`sha1`) using constant-time comparison before extracting any tarball.
* **Bounded Streaming:** Enforces strict compressed (25 MB), uncompressed (60 MB), single-file (5 MB), and file-count (3,000) limits independently of `Content-Length`, with a 15-second network timeout.
* **Safe Paths & Redirects:** Rejects Zip-Slip (`../`) archive entries and blocks HTTP redirects outside `*.npmjs.org`.
* **Coverage Transparency:** Any file skipped due to size limits or AST parse failures is surfaced explicitly instead of producing a misleading `Clean` result.

---

## Roadmap

* [ ] Policy & noise control config (`.cap-diffrc.json`) for auditable rule overrides and allowlists
* [ ] `pnpm-lock.yaml` and `yarn.lock` support
* [ ] Transitive dependency change graph visualization
* [ ] Python (`PyPI` / `requirements.txt` / `uv.lock`) support

## License

MIT
