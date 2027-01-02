# Liebreich Zero-Egress Security & EU Compliance Gate

> **Quick copy:** `uses: Liebreich-Software/zero-egress-compliance-gate@v1` (release `v1.1.2`, 100% zero-egress, SARIF 2.1.0).

[![EU CRA Art. 14 · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?kind=cra)](https://liebreichsoftware.com/tools/cra-sbom-check/)
[![EU AI Act · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?kind=ai-act)](https://liebreichsoftware.com/tools/cra-sbom-check/)
[![NIS2 / DORA Hygiene · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?kind=nis2)](https://liebreichsoftware.com/verify/)

Deterministic, **100% zero-egress** GitHub Action (`action.yml`) and pure Python 3 standard-library CLI (`src/liebreich_gate.py`) that runs completely inside your GitHub Actions runner—zero source code or telemetry ever leaves your runner.

Outputs on every Pull Request or push:
1. **SARIF 2.1.0** report (`liebreich-gate.sarif.json`) for native **GitHub Security / Code Scanning** alerts.
2. **Deterministic Markdown PR Summary** (`liebreich-gate-summary.md`, automatically appended to `$GITHUB_STEP_SUMMARY`).
3. **SHA-256 / RFC 8032 Ed25519 Tamper-Evident Audit Receipt JSON** (`liebreich-gate-evidence.json`) for **DORA**, **NIS2**, **EU AI Act**, and **ISO 27001** audit trails.

---

## Quickstart (Copy-Paste GitHub Actions Workflow)

```yaml
name: Liebreich Zero-Egress Security & EU Compliance Gate

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  compliance-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

      - name: Run Liebreich Zero-Egress Gate
        id: liebreich
        uses: Liebreich-Software/zero-egress-compliance-gate@v1
        with:
          path: "."
          fail-on: "high"
          sarif-out: "liebreich-gate.sarif.json"
          summary-out: "liebreich-gate-summary.md"
          evidence-out: "liebreich-gate-evidence.json"
          # Optional: supply a 64-hex-char Ed25519 32-byte seed via GitHub Secrets
          # signing-key-env: "LIEBREICH_ED25519_SEED"
        env:
          # LIEBREICH_ED25519_SEED: ${{ secrets.LIEBREICH_ED25519_SEED }}
          PYTHONUNBUFFERED: "1"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@4dd16135b69a43b6c8efb853346f8437d92d3c93 # v3
        with:
          sarif_file: ${{ steps.liebreich.outputs.sarif-path }}

      - name: Upload Tamper-Evident Audit Receipt
        if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        with:
          name: liebreich-audit-receipt
          path: |
            ${{ steps.liebreich.outputs.evidence-path }}
            ${{ steps.liebreich.outputs.summary-path }}
          retention-days: 90
```

---

## Implemented Rule Packs (Zero External Dependencies)

### 1. Zero-Egress Secret & Credential Leak Guard
- `LSEC-001` (`HIGH`): AWS keys (`AKIA`/`ASIA` + `aws_secret_access_key`), GitHub tokens (`ghp_`/`github_pat_`/etc.), Stripe live keys (`sk_live_`/`rk_live_`), Slack tokens, Resend keys, OpenAI keys, Azure Storage `AccountKey`.
- `LSEC-002` (`HIGH`): Embedded PEM private key blocks (`RSA`, `EC`, `DSA`, `OPENSSH`, `PGP`).
- `LSEC-003` (`HIGH`): Hardcoded database URIs (`postgres`, `mysql`, `mongodb`, `redis`, `amqp`) with embedded non-placeholder passwords.
- `LSEC-004` (`HIGH`): Hardcoded JWT literals and high-entropy secret assignments.
- **False-positive controls:** Placeholder suppression (`EXAMPLE`, `YOUR_API_KEY`, `${...}`), fixture folder suppression (`fixtures/`, `__fixtures__/`, `testdata/`), inline `# liebreich:ignore` / `// liebreich:ignore`, and **automatic secret redaction** in all outputs.

### 2. High-Signal Security Invariant Rules
- `LINV-001` (`HIGH`): Disabled TLS verification (`verify=False`, `InsecureSkipVerify: true`, `rejectUnauthorized: false`, `VERIFY_NONE`, `ssl._create_unverified_context`).
- `LINV-002` (`HIGH`/`MEDIUM`): Cloud metadata SSRF endpoints (`169.254.169.254`, `metadata.google.internal`, `100.100.100.200`) and unbound `0.0.0.0` service listeners.
- `LINV-003` (`HIGH`): Unsafe archive extraction (`tarfile`/`zipfile` `.extractall()` without `filter='data'` or containment checks) and unvalidated Go `filepath.Join()` path joins.
- `LINV-004` (`HIGH`): Dynamic `eval()`/`exec()`, `subprocess(..., shell=True)`, `os.system()`, `child_process.exec()`, `dangerouslySetInnerHTML`, and SQL string interpolation.
- `LINV-005` (`MEDIUM`): Weak cryptographic primitives (`MD5`, `SHA-1`, `DES`, `RC4`, `ECB`, excluding `usedforsecurity=False`) and non-CSPRNG token generation.

### 3. EU Compliance Evidence Checks (DORA / NIS2 / EU AI Act)
- `LEUC-001` (`MEDIUM`/`LOW`): `SECURITY.md` presence, vulnerability reporting channel, and freshness (`<= 365 days`).
- `LEUC-002` (`MEDIUM`/`LOW`): Lockfile (`package-lock.json`, `uv.lock`, `poetry.lock`, `go.sum`, `Cargo.lock`, `Gemfile.lock`) and CycloneDX/SPDX SBOM hygiene, plus unpinned `requirements.txt` lines.
- `LEUC-003` (`HIGH`/`MEDIUM`): `.github/workflows/*.yml` supply-chain security—40-char commit SHA action pinning, `permissions: write-all` detection, and untrusted `github.event.*` expression injection in `run:` steps.
- `LEUC-004` (`MEDIUM`): AI SDK/model detection paired with EU AI Act Art. 50/27 provenance and `AI_INVENTORY.md` / `MODEL_CARD.md` verification.

---

## Local CLI Usage & Offline Receipt Verification

```bash
# Run scan locally (pure Python 3 stdlib, zero pip installs)
python3 src/liebreich_gate.py \
  --path . \
  --sarif-out liebreich-gate.sarif.json \
  --summary-out liebreich-gate-summary.md \
  --evidence-out liebreich-gate-evidence.json \
  --fail-on high

# Optional: verify tamper-evident receipt offline (SHA-256 + Ed25519 if signed)
python3 src/liebreich_gate.py --verify-evidence liebreich-gate-evidence.json
```

---

## Zero-Egress Atlassian Marketplace Companion Suite (Free for 1–10 Users)

Running compliance workflows in **Jira Cloud** or **Confluence Cloud**? Extend this zero-egress CI gate with our **19 live `Runs on Atlassian` Forge apps** (100% inside Atlassian Cloud — `0` external egress domains, `0` third-party LLM APIs):

| Product | Platform | Compliance / Workflow Scope | Direct Marketplace Install |
| :--- | :--- | :--- | :--- |
| **AIActVault** | Confluence Cloud | EU AI Act (2024/1689) system register, Art. 5/6 risk lattice, Art. 27 FRIA & Art. 4 literacy | [Install Free (1–10 Users)](https://marketplace.atlassian.com/apps/3301040444) |
| **ZeroLeak DLP (Jira)** | Jira & JSM | Secret & PII scanner (AWS/GitHub/Stripe keys, IBANs, cards, tax IDs) — zero plaintext retention | [Install Free (1–10 Users)](https://marketplace.atlassian.com/apps/462330006) |
| **ZeroLeak DLP (Confluence)** | Confluence Cloud | Real-time secret & PII detection with SHA-256 auditor evidence inside Confluence | [Install Free (1–10 Users)](https://marketplace.atlassian.com/apps/4030963331) |
| **AssetVault IT** | Jira Cloud | Zero-egress ITAM & CMDB: hardware, SaaS spend, TLS cert & renewal alerts (<30d) | [Install Free (1–10 Users)](https://marketplace.atlassian.com/apps/663331649) |
| **RiskVault ISO** | Jira Cloud | ISO 27001 & EU DORA risk register with 5×5 matrix & tamper-evident exports | [Install Free (1–10 Users)](https://marketplace.atlassian.com/apps/4263322787) |
| **PolicyGate ISO** | Confluence Cloud | Version-bound policy approvals & Read & Understood attestations for ISO 27001 / SOC 2 | [Install Free (1–10 Users)](https://marketplace.atlassian.com/apps/2670390759) |

Browse all 19 live zero-egress apps at **[liebreichsoftware.com/apps/](https://liebreichsoftware.com/apps/)** · Instant WCAG 2.2 AA (BFSG/EAA), GDPR & DORA web audits at **[liebreichsoftware.com/pricing/](https://liebreichsoftware.com/pricing/)**.

---

## License & Companion Compliance Services

- **This Action & CLI (`zero-egress-compliance-gate`):** **€0 (MIT Open-Source)** — full zero-egress CLI & composite GitHub Action (`LSEC`, `LINV`, `LEUC` checks), SARIF 2.1.0 output, Markdown `$GITHUB_STEP_SUMMARY`, and SHA-256 / Ed25519 audit receipts on your own runner.
- **EU Compliance Web Audits & APIs (GDPR, WCAG 2.2 / BFSG, NIS2/DORA):** [liebreichsoftware.com/pricing/](https://liebreichsoftware.com/pricing/) *(Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.)*.
- **German `01.01.2027` E-Invoicing (`XRechnung 3.0.2` / `ZUGFeRD 2.3`):**
  - **Free Online RAM-Only Validator (German Server-RAM · up to 6 MB ZUGFeRD PDF / 2 MB XML · 0 disk storage) + 19 € Open-Source KoSIT v1.6.3 Report (§ 19 UStG final price):** [liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/)
  - **19 € Technical Single-Error Diagnosis (0 invoice upload · § 19 UStG final price):** [liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#diagnose-ohne-rechnung](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#diagnose-ohne-rechnung)
  - **48h-Fixpaket (`390 €` final price, § 19 UStG — bis zu 5 anonymisierte Musterdateien, CI-Check, 30 Tage Regression-Check, Stripe oder B2B-Rechnung):** [DE](https://liebreichsoftware.com/de/e-rechnung-48h-fix/) · [EN](https://liebreichsoftware.com/en/germany-einvoicing-2027-xrechnung-fix/) · [23 German Error-Fix Guides & 26 Auto-Fix Rules](https://liebreichsoftware.com/tools/de/xrechnung-fehler/) · [CI Release Gate (`99 €`/`199 €`/mo, § 19 UStG)](https://liebreichsoftware.com/de/e-rechnung-release-gate/) · [XRechnung GitHub Action (`v1.2.0`)](https://github.com/Liebreich-Software/xrechnung-en16931-action)

---

## Running the Test Suite

```bash
python3 -m unittest discover -s tests -v
# or with pytest:
pytest -v
```

---

## Direct Self-Serve Pricing & Air-Gapped Self-Host

- **Prepaid API & Agent Wallet (`€19` one-time, `2,000` Pro calls, never expires · Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.):** [liebreichsoftware.com/pricing/?plan=agent-credits-19](https://liebreichsoftware.com/pricing/?plan=agent-credits-19)
- **Air-Gapped Self-Host Docker Kit (`€490/yr` Single · `€1,490/yr` Agency · Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.):** [Liebreich-Software/liebreich-selfhost-kit](https://github.com/Liebreich-Software/liebreich-selfhost-kit) (KoSIT v1.6.3 E-Rechnung + Shopify ScriptTag Rescue)
- **All `80` Fixed-Price SKUs (`18` Stripe Payment Methods):** [liebreichsoftware.com/pricing/](https://liebreichsoftware.com/pricing/)
