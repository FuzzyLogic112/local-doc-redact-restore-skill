# Vault Safety, Verdicts & Report Reference

## 1. Zero-Exposure Operational Model

1. **Before redaction**: Never load sensitive source files into LLM context (`read_file`, `cat`, `grep`, clipboard paste). Run `redact_restore.py redact` locally first.
2. **Vault storage**: Place `vault.json` outside `--out-dir` (e.g., `.redact-vault/session.vault.json`). Add `.redact-vault/` and `*.vault.json` to `.gitignore`. Delete the vault file after final restoration if no further rounds are needed.
3. **Zero raw PII in reports**: All audit reports display masked previews (`138*****001`, `林**`, `sk-p***(39 chars)`) rather than raw values.

## 2. Four-State Verdict Contract

| Verdict | Exit Code | Meaning | Allowed Action |
|---|---|---|---|
| `PASS` | `0` | All files processed cleanly, originals unchanged, 0 residual PII/vault hits, 0 unknown/mangled placeholders on restore. | Safe to send `.redacted.*` to external AI or deliver `.restored.*`. |
| `WARN` | `0` | Processing succeeded, but manual review is required (e.g., `.docx`/`.xlsx` contains embedded images, vault placed inside `--out-dir`, or AI reply contained mangled/unknown placeholders). | Review every `WARN` line before uploading or delivering. |
| `FAIL` | `1` | Residual PII/vault value found in output, original file integrity failed, or independent `audit` detected unredacted sensitive data. | **BLOCK** upload/delivery; inspect findings and re-run with `--term` / `--rules`. |
| `UNVERIFIED` | `2` | Fail-closed stop on scanned/binary PDF, image file, legacy binary Office doc, archive, encrypted Office file, or missing input. | **DO NOT** upload raw file; convert locally or use verified local OCR + manual visual review. |

## 3. Recommended Prompt Snippet for External AI

Attach this snippet whenever sending `.redacted.*` files to any cloud LLM:

```text
请严格原样保留文档中的所有双中括号占位符（如 [[COMPANY_01]]、[[PERSON_01]]、[[PHONE_01]]），
不要翻译、改写、拆分、删除括号或编造新编号。
```
