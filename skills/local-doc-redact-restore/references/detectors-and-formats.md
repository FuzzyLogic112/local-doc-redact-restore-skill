# Detectors, Formats & Custom Rules Reference

## 1. Built-In Bilingual Detectors (Zero External Dependencies)

| Category | Placeholder | Detection & Validation Logic |
|---|---|---|
| `ID_CARD` | `[[ID_CARD_01]]` | 18-digit Chinese Resident ID validated by calendar date + **GB 11643-1999 MOD 11-2** checksum (prevents false positives on ordinary 18-digit order numbers). |
| `USCC` | `[[USCC_01]]` | 18-char Chinese Unified Social Credit Code validated by **GB 32100-2015 MOD 31** checksum. |
| `BANK_CARD` | `[[BANK_CARD_01]]` | 16–19 digit bank/credit card numbers (plain or spaced/dashed) validated via **Luhn checksum** (excludes trivial repeating digits and validated ID cards). |
| `PHONE` | `[[PHONE_01]]` | Chinese mobile numbers (`1[3-9]\d{9}` with optional `+86`/spaces/dashes), Chinese landlines (`0\d{2,3}-\d{7,8}`), and international phone numbers (`+...`). |
| `EMAIL` | `[[EMAIL_01]]` | Standard email addresses. |
| `SSN` | `[[SSN_01]]` | US SSN (`XXX-XX-XXXX`) excluding invalid `000`/`666`/`9xx` areas. |
| `PLATE` | `[[PLATE_01]]` | Chinese license plates (including new-energy green plates). |
| `IP_ADDR` | `[[IP_ADDR_01]]` | IPv4 addresses (keeps `127.0.0.1`/`0.0.0.0` readable unless `--strict` is passed). |
| `SECRET` | `[[SECRET_01]]` | PEM private keys, OpenAI `sk-...`, GitHub `ghp_`/`gho_`/`github_pat_`, AWS `AKIA`/`ASIA`, Google `AIza`, JWT tokens, DB URLs with passwords, Bearer tokens, `api_key`/`password` assignments. |
| `COMPANY` | `[[COMPANY_01]]` | Chinese corporate entities (`有限公司`/`股份有限公司`/`合伙企业`/`集团`/`事务所`/`研究院` etc.), English suffixes (`Inc.`, `LLC`, `Ltd.`, `Corp.`, `Co., Ltd.`), and labeled contract parties (`甲方`/`乙方`/`用人单位`). |
| `PERSON` | `[[PERSON_01]]` | Labeled Chinese/English person fields (`姓名`/`联系人`/`法定代表人`/`Name`/`Prepared by`) plus cross-file CSV entity column seeding. |
| `ADDRESS` | `[[ADDRESS_01]]` | Labeled Chinese/English address lines (`住址`/`住所`/`通讯地址`/`Address`). |
| `CUSTOM` / `<TAG>` | `[[PROJECT_01]]` | User-specified terms via `--term "TAG:value"` or `--rules custom_rules.json`. |

## 2. Supported Formats & Honest Boundaries

| Format | Support Level | Technical Details |
|---|---|---|
| `.json` | Full bidirectional + structured JSON key inspection | Parses JSON AST to redact & audit sensitive credential keys (`password`, `apiKey`, `client_secret`, `*Token`, etc.) and PII keys (in `pii` mode; preserved in `secrets_only` mode). Invalid JSON syntax fails closed as `UNVERIFIED` (`JSON_PARSE_ERROR`). |
| `.env` (including bare `.env` dotfiles) | Full bidirectional + key-value inspection | Supports exact `.env`, `.env.<profile>`, and `*.env` files; redacts & audits sensitive `KEY=VALUE` assignments while preserving comments, quotes, and unrelated keys. |
| `.txt`, `.md`, `.log`, `.yaml`, `.yml`, `.ini`, `.xml`, `.html`, `.sql` | Full bidirectional (`redact` / `restore` / `audit`) | Auto-detects UTF-8-SIG / UTF-8 / GB18030 / GBK; writes clean UTF-8 with alphanumeric word-boundary protection so short names (e.g. `Ann`) never corrupt unrelated words (`Annual`). |
| `.csv`, `.tsv` | Full bidirectional + shared column rules across `redact` & `audit` | Auto-detects UTF-8 & Windows GBK/GB18030; `redact` and standalone `audit` share identical sensitive column rules (`姓名`/`Name`/`Company`/`api_key` etc., respecting `--mode secrets_only`), and standalone `audit` requires/creates no vault file. |
| `.docx` (OOXML Word) | Full bidirectional (zero external deps) | Processes `word/document.xml` (paragraphs, tables, text boxes), `word/header*.xml`, `word/footer*.xml`, footnotes/endnotes/comments, and `docProps/core.xml` metadata. Merges split `<w:r><w:t>` runs per paragraph so Word's XML splitting cannot hide PII. Flags embedded `word/media/*` images as UNVERIFIED; no public output. |
| `.xlsx` (OOXML Excel) | Full bidirectional (zero external deps) | Processes `xl/sharedStrings.xml`, worksheet `inlineStr` cells, and `docProps/core.xml` metadata while preserving formulas and numeric cells. Flags `xl/media/*` as UNVERIFIED; no public output. |
| `.pdf`, `.png`, `.jpg`, `.webp`, `.doc`, `.xls`, `.zip`, encrypted Office docs | **Fail-Closed (`UNVERIFIED`)** | Refuses to fabricate a "clean" output when image pixels, legacy binaries, or encrypted containers cannot be verified safely offline. |

## 3. Custom Rules JSON Schema (`--rules`)

```json
{
  "custom_terms": [
    { "value": "ProjectAurora", "category": "PROJECT" },
    { "value": "星澜集团内部简称", "category": "COMPANY" },
    "CustomInternalCodeword"
  ]
}
```

Placeholder examples show logical categories; actual v2 tokens include a session prefix. Encoding/formatting round trips are semantic, not byte identical.
