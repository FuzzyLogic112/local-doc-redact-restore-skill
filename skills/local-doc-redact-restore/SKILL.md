---
name: local-doc-redact-restore
description: Use when the user wants to locally redact, mask, or anonymize sensitive documents (contracts, payroll CSVs, Word DOCX, Excel XLSX, logs, notes) before sending them to an external AI or sharing publicly, or restore real names and values back into AI-edited outputs — 适用于发给 AI 或外发前本地文档脱敏、隐私打码、残留检查及收到回复后一键还原场景.
license: MIT
metadata:
  version: "0.1.1"
compatibility: Cross-platform (Windows, macOS, Linux) with Python 3.9+ and zero third-party dependencies; includes a Windows PowerShell 5.1+ UTF-8 wrapper.
---

# Local Document Bidirectional Redact & Restore

Sanitize local documents **100% offline** into semantic, collision-proof placeholders (`[[COMPANY_01]]`, `[[PERSON_01]]`, `[[PHONE_01]]`, `[[ID_CARD_01]]`, etc.), verify zero detectable PII remains, and accurately restore real values after an external AI edits or analyzes the redacted output.

## Hard Guardrails (Read First)

1. **Zero-Exposure First — NEVER read raw source files before redacting.** Do NOT run `read_file`, `cat`, `Get-Content`, `grep`, or print raw contents of user documents before running the local script. Reading raw files puts PII directly into LLM context before redaction happens. Always run `redact_restore.py redact` in the local shell first, then read ONLY the `.redacted.*` output and masked audit report.
2. **Original files are strictly read-only.** Never overwrite original documents. Write outputs to a separate `--out-dir` (`<name>.redacted.<ext>`).
3. **Vault stays local and isolated.** Store `vault.json` in a dedicated local folder OUTSIDE `--out-dir` (e.g., `./.redact-vault/session.vault.json`). NEVER open, print, log, upload, or commit `vault.json`, and NEVER print raw sensitive strings in summaries or reports (only masked previews and category counts).
4. **Fail closed on binary, scanned, or encrypted files.** Image-only PDFs, PNG/JPG scans, encrypted DOCX/XLSX, legacy `.doc`/`.xls`, and archives MUST report `UNVERIFIED` — NEVER certify them safe for external upload. Embedded media in Office documents is UNVERIFIED; stop publication and request local review.
5. **Audit AI-edited outputs during restore.** When restoring AI replies, flag any mangled brackets (e.g., `【COMPANY_01】`), hallucinated/unknown placeholders (e.g., `[[PERSON_99]]`), or leftover tokens instead of silently passing broken text.

## Core Workflow

Invoke bundled scripts through their interpreter (`python` or `powershell -NoProfile -ExecutionPolicy Bypass -File ...`), never by bare path.

### Step 1 — Local Redaction & Second-Pass Residual Audit

Pass all related files from the same task in ONE command so CSV columns (`姓名`, `公司`, `Name`, etc.) seed a shared vault and cross-file entities receive identical placeholders across `.csv`, `.docx`, `.xlsx`, and `.txt`/`.md`:

```powershell
# Cross-platform Python (zero third-party dependencies)
python scripts/redact_restore.py redact \
  "path/to/payroll_gbk.csv" "path/to/contract.docx" \
  --out-dir "./redacted-for-ai" \
  --vault "./.redact-vault/session.vault.json" \
  --term "PROJECT:InternalCodename" \
  --report "./redacted-for-ai/redaction-audit.md"
```

On Windows with Chinese characters or spaces in paths, you may also use the PowerShell 5.1+ UTF-8 wrapper:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass \
  -File scripts\Invoke-LocalRedact.ps1 \
  -Action redact \
  -Inputs @(".\薪资表_GBK.csv", ".\劳动合同.docx") \
  -OutDir ".\脱敏输出" \
  -Vault ".\.redact-vault\session.vault.json" \
  -Report ".\脱敏输出\审计报告.md"
```

   - Exit codes: 0 PASS only; 1 FAIL; 2 WARN/UNVERIFIED or safety validation failure.

### Step 2 — Inspect Audit Report & Hand Off Safely to AI

1. Read ONLY the generated Markdown audit report (`redaction-audit.md`) and `.redacted.*` files.
2. Check the verdict:
   - PASS: no residual hits in supported coverage; not proof of anonymization. Human review and recipient authorization required.
   - WARN: local restore draft only, manual review required (exit 2). Embedded media/unknown components block as UNVERIFIED; vault inside output directory is refused.
   - `FAIL` / `UNVERIFIED`: DO NOT upload raw or unverified files; explain exact reason code and remediation.
3. Give the user the placeholder-preservation instruction to paste with the redacted document:
   > Keep all double-bracket placeholders (`[[COMPANY_01]]`, `[[PERSON_01]]`, `[[PHONE_01]]`) verbatim — do not translate, reformat, split, or invent new numbers.

### Step 3 — Restore Real Values into AI Output

Once the AI produces a reviewed contract, summary, or reply (`ai_reviewed.md` or `contract_reviewed.docx`):

```powershell
python scripts/redact_restore.py restore \
  "./ai_reviewed.md" \
  --out-dir "./restored-final" \
  --vault "./.redact-vault/session.vault.json" \
  --report "./restored-final/restore-audit.md"
```

- If the AI accidentally altered brackets or casing (e.g., `【COMPANY_01】` or `[company_01]`), inspect the `WARN` table first, then re-run with `--fix-mangled` to recover unambiguous drift cleanly.
- If the AI invented an unknown placeholder (e.g., `[[PERSON_99]]`), highlight it to the user for manual review.

### Step 4 — Optional Independent Outbound Audit

Before sharing any `.redacted.*` or manually edited **outbound** file externally (do NOT run this on private `.restored.*` outputs that intentionally contain real data), run a standalone check:

```powershell
python scripts/redact_restore.py audit "./redacted-for-ai/outbound.redacted.md" --vault "./.redact-vault/session.vault.json"
```

## Common Rationalizations to Reject

| Rationalization | Why It Fails | Required Action |
|---|---|---|
| "Let me `read_file` the contract first to see what fields need redacting." | Sends raw PII straight to cloud LLM context before redaction even runs. | Run `redact_restore.py redact` locally first; read only `.redacted.*` and the masked report. |
| "Put `vault.json` next to the `.redacted.*` files so everything is in one folder." | User zips/uploads the folder and leaks the exact decryption key alongside redacted files. | Keep `vault.json` strictly outside `--out-dir` (e.g. `.redact-vault/`) and remind user to delete after restore. |
| "The scanned PDF had no extractable text, so 0 PII found -> PASS!" | Image pixels still contain full visible PII; 0 text hits is a blind spot, not safety. | Fail closed with `UNVERIFIED` (`SCANNED_OR_BINARY_PDF`). |
| "Show `张三 -> [[PERSON_01]]` in the summary so the user can verify." | Turns the chat log and report into a raw PII leak. | Show only masked previews (`张* -> [[PERSON_01]]`) and counts. |
| "Just `str.replace` placeholders on AI output without checking leftovers." | Silently leaves mangled `【COMPANY_01】` or hallucinated `[[PERSON_99]]` in final contracts. | Always run `restore` with placeholder health audit and inspect any `WARN`. |

## Bundled References

- Read `references/detectors-and-formats.md` for detector coverage (GB 11643-1999, GB 32100-2015, Luhn, secrets, custom rules JSON) and DOCX/XLSX/CSV/PDF boundaries.
- Read `references/report-and-vault-safety.md` for vault lifecycle rules, exit codes, and report verdict definitions.

## Current Vault 2 safety contract
- Use a new or empty output directory, a new vault filename outside the directory, and new report paths. Explicit reuse is --reuse-vault old.json --vault new.json; never replace a previous mapping. Retain both locally.
- Preserve entire session-prefixed placeholders, e.g. [[SABCDEFGHIJKLMNOP_EMAIL_01]]. Original literal placeholders are encoded and recovered. v1 vaults cannot be imported safely; re-redact a local original or recover using the known matching old tool offline in a separate private folder, manually verify it, then re-redact.
- Only PASS exits 0. FAIL exits 1. WARN, UNVERIFIED and safety validation errors exit 2. A non-PASS redact batch publishes no document/mapping. Restore WARN is a local review draft only.
- Audit scans actual supported Office XML and attributes. Unknown components, images, external links, sensitive numeric cells and unsafe formulas/caches block. A standard derived thumbnail is removed before publication.
- Reports hide names, paths and value fragments. Sensitive output filenames are refused. Store plaintext vaults securely.
