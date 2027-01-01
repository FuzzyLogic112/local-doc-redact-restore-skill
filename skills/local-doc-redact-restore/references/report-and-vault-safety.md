# Vault Safety, Verdicts & Report Reference

## 1. Zero-Exposure Operational Model

1. **Before redaction**: Never load sensitive source files into LLM context (`read_file`, `cat`, `grep`, clipboard paste). Run `redact_restore.py redact` locally first.
2. **Vault storage**: Place `vault.json` outside `--out-dir` (e.g., `.redact-vault/session.vault.json`). Add `.redact-vault/` and `*.vault.json` to `.gitignore`. Delete the vault file after final restoration if no further rounds are needed.
3. **Zero raw PII in reports**: Legacy reports displayed masked previews (`138*****001`, `林**`, `sk-p***(39 chars)`) rather than raw values; current reports hide all value fragments and filenames/paths.

## 2. Four-State Verdict Contract

| Verdict | Exit Code | Meaning | Allowed Action |
|---|---|---|---|
| `PASS` | `0` | All files processed cleanly, originals unchanged, 0 residual PII/vault hits, 0 unknown/mangled placeholders on restore. | Manually review before sending `.redacted.*` to external AI or deliver `.restored.*`. |
| WARN | 2 | Local restored draft has unknown or mangled tokens. | Manual review; never automatically deliver. |
| `FAIL` | `1` | Residual PII/vault value found in output, original file integrity failed, or independent `audit` detected unredacted sensitive data. | **BLOCK** upload/delivery; inspect findings and re-run with `--term` / `--rules`. |
| `UNVERIFIED` | `2` | Fail-closed stop on scanned/binary PDF, image file, legacy binary Office doc, archive, encrypted Office file, or missing input. | **DO NOT** upload raw file; convert locally or use verified local OCR + manual visual review. |

## 3. Recommended Prompt Snippet for External AI

Attach this snippet whenever sending `.redacted.*` files to any cloud LLM:

```text
请严格原样保留文档中的所有双中括号占位符（如 [[COMPANY_01]]、[[PERSON_01]]、[[PHONE_01]]），
不要翻译、改写、拆分、删除括号或编造新编号。
```

Vault v2 adds a random session scope; use a new vault filename even when explicitly reusing a previous mapping. Unknown Office components and embedded media block publication. Do not automatically import v1 mappings; consult README for local migration.
