# 本地文档双向脱敏与还原实测审计报告（v0.1.0）

本报告由 `local-doc-redact-restore` Skill 及零第三方依赖引擎在真实 Windows 10 环境（含中文与空格路径 `%TEMP%\本地脱敏实测 中文 空格`）下运行生成。所有测试样例均为程序生成的 **100% 合成数据**，报告正文全程**零明文敏感信息输出**。

## 总览摘要

| 场景 | 验证内容 | 预期结论 | 实测结论 | 退出码 |
|---|---|---|---|---|
| 场景 1 · 多格式跨文件脱敏 | GBK CSV + 拆分 XML run 的 DOCX + 含公式 XLSX + 密钥日志统一脱敏与二次残留审计 | `PASS` | **`PASS`**（0 残留、原文件 SHA-256 零改动） | `0` |
| 场景 2 · AI 改写稿一键还原 | 还原外部 AI 修改稿（含全角畸变 `【COMPANY_01】` 与幻觉编号 `[[PERSON_99]]`） | `WARN`（恢复畸变并拦截幻觉） | **`WARN`**（自动恢复 `【COMPANY_01】`、精准告警 `[[PERSON_99]]`） | `0` |
| 场景 3 · 图片盲区与扫描 PDF 门禁 | 含公章图片的 DOCX (`WARN`) + 扫描件 PDF (`UNVERIFIED`) | `UNVERIFIED`（Fail-Closed） | **`UNVERIFIED`**（`SCANNED_OR_BINARY_PDF` + `EMBEDDED_MEDIA_REVIEW_REQUIRED`） | `2` |
| 场景 4 · 独立外发前复检 (`audit`) | 同时复检未脱敏原件与已脱敏件 | `FAIL`（拦截原件、放行脱敏件） | **`FAIL`**（原件拦截，脱敏件 `PASS`） | `1` |
| 脚本自动化测试 | `python -m unittest discover -s tests -v`（7 个测试组） | 全部 `OK` | **7 / 7 `OK`** | `0` |

---

## 第一部分：真实场景运行报告

### 场景 1：多格式跨文件联合脱敏（GBK CSV + DOCX + XLSX + TXT，`PASS`）

### 本地文档脱敏与残留风险审计报告

- **最终结论 (Verdict)**: `PASS` — 通过 (PASS)
- **执行时间**: `2027-01-01 16:22:07 +0800` (`2027-01-01T08:22:07Z`)
- **本地环境**: `Windows-10-10.0.19045-SP0` | Python `3.13.7` | 100% 离线本地执行
- **本地映射库 (Vault)**: `%USERPROFILE%\AppData\Local\Temp\本地脱敏实测 中文 空格\.redact-vault\session.vault.json`（**仅限本地保存，严禁发送给外部 AI 或提交 Git**）

#### 1. 文件处理明细（原文件只读未改动）

| 源文件 | 格式 | 状态 | 命中脱敏统计 | 二次残留检测 | 输出文件 |
|---|---|---|---|---|---|
| `薪资与报销表_GBK.csv` | `csv` | **PASS** | `BANK_CARD:2, COMPANY:2, EMAIL:2, ID_CARD:2, PERSON:2, PHONE:2` | 0 残留 (CLEAN) | `薪资与报销表_GBK.redacted.csv` |
| `劳动合同与保密协议.docx` | `docx` | **PASS** | `ADDRESS:1, BANK_CARD:1, COMPANY:3, EMAIL:2, ID_CARD:1, METADATA:2, PERSON:4, PHONE:2, PLATE:1, PROJECT:1, USCC:1` | 0 残留 (CLEAN) | `劳动合同与保密协议.redacted.docx` |
| `项目预算与客户名单.xlsx` | `xlsx` | **PASS** | `COMPANY:2, EMAIL:1, METADATA:1, PERSON:2, PHONE:1` | 0 残留 (CLEAN) | `项目预算与客户名单.redacted.xlsx` |
| `线上报错日志与配置.txt` | `txt` | **PASS** | `COMPANY:2, EMAIL:1, IP_ADDR:1, PERSON:1, PROJECT:1, SECRET:3, SSN:1` | 0 残留 (CLEAN) | `线上报错日志与配置.redacted.txt` |

#### 2. 占位符映射摘要（仅展示打码预览，绝不输出明文）

| 占位符 | 实体类别 | 安全打码预览 |
|---|---|---|
| `[[ADDRESS_01]]` | `ADDRESS` | `北京***号楼` |
| `[[BANK_CARD_01]]` | `BANK_CARD` | `622**********012` |
| `[[BANK_CARD_02]]` | `BANK_CARD` | `622**********021` |
| `[[COMPANY_01]]` | `COMPANY` | `星澜***公司` |
| `[[COMPANY_02]]` | `COMPANY` | `No***c.` |
| `[[EMAIL_01]]` | `EMAIL` | `li***@example.test` |
| `[[EMAIL_02]]` | `EMAIL` | `ch***@example.test` |
| `[[ID_CARD_01]]` | `ID_CARD` | `110************016` |
| `[[ID_CARD_02]]` | `ID_CARD` | `310************027` |
| `[[IP_ADDR_01]]` | `IP_ADDR` | `10***92` |
| `[[PERSON_01]]` | `PERSON` | `林**` |
| `[[PERSON_02]]` | `PERSON` | `陈**` |
| `[[PERSON_03]]` | `PERSON` | `Al***er` |
| `[[PHONE_01]]` | `PHONE` | `138*****001` |
| `[[PHONE_02]]` | `PHONE` | `139*****002` |
| `[[PLATE_01]]` | `PLATE` | `京A***12` |
| `[[PROJECT_01]]` | `PROJECT` | `Pr***ra` |
| `[[SECRET_01]]` | `SECRET` | `sk-p***(40 chars)` |
| `[[SECRET_02]]` | `SECRET` | `ghp_***(36 chars)` |
| `[[SECRET_03]]` | `SECRET` | `post***(59 chars)` |
| `[[SSN_01]]` | `SSN` | `123*****789` |
| `[[USCC_01]]` | `USCC` | `911************455` |

#### 3. 风险提醒与未验证说明

所有支持格式文件均通过原文件零改动校验与二次残留扫描，可安全将 `.redacted.*` 文件交给外部 AI 处理。

#### 4. 发给外部 AI 时推荐附带的占位符保护提示词

```text
请严格原样保留文档中的所有双中括号占位符（如 [[COMPANY_01]]、[[PERSON_01]]、[[PHONE_01]]），不要翻译、改写、拆分、删除括号或编造新编号。
```

---

### 场景 2：AI 改写稿本地还原与占位符健康校验（`WARN`）

### 脱敏文档本地一键还原校验报告

- **最终结论 (Verdict)**: `WARN` — 通过但需人工复核提醒 (WARN)
- **执行时间**: `2027-01-01 16:22:08 +0800` (`2027-01-01T08:22:08Z`)
- **本地映射库 (Vault)**: `%USERPROFILE%\AppData\Local\Temp\本地脱敏实测 中文 空格\.redact-vault\session.vault.json`（**仅限本地保存，严禁发送给外部 AI 或提交 Git**）

#### 1. 还原与占位符健康校验明细

| 输入文件 | 输出还原文件 | 状态 | 还原统计 | 畸变/未知/残留告警 |
|---|---|---|---|---|
| `AI审查修改稿.md` | `AI审查修改稿.restored.md` | **WARN** | `COMPANY:1, PERSON:1` | 畸变占位符 1 处；未知占位符: [[PERSON_99]]；残留未还原: [[PERSON_99]] |

---

### 场景 3：嵌入图片提醒与扫描件 PDF Fail-Closed 拦截（`UNVERIFIED`）

### 本地文档脱敏与残留风险审计报告

- **最终结论 (Verdict)**: `UNVERIFIED` — 未验证 / 拒绝放行 (UNVERIFIED)
- **执行时间**: `2027-01-01 16:22:09 +0800` (`2027-01-01T08:22:09Z`)
- **本地环境**: `Windows-10-10.0.19045-SP0` | Python `3.13.7` | 100% 离线本地执行
- **本地映射库 (Vault)**: `%USERPROFILE%\AppData\Local\Temp\本地脱敏实测 中文 空格\.redact-vault\edge.vault.json`（**仅限本地保存，严禁发送给外部 AI 或提交 Git**）

#### 1. 文件处理明细（原文件只读未改动）

| 源文件 | 格式 | 状态 | 命中脱敏统计 | 二次残留检测 | 输出文件 |
|---|---|---|---|---|---|
| `合同含公章图片.docx` | `docx` | **WARN** | `ADDRESS:1, BANK_CARD:1, COMPANY:3, EMAIL:2, ID_CARD:1, METADATA:2, PERSON:4, PHONE:2, PLATE:1, USCC:1` | 0 残留 (CLEAN) | `合同含公章图片.redacted.docx` |
| `体检报告扫描件.pdf` | `pdf` | **UNVERIFIED** | — | `SCANNED_OR_BINARY_PDF` | 无（Fail-Closed 拦截） |

#### 2. 占位符映射摘要（仅展示打码预览，绝不输出明文）

| 占位符 | 实体类别 | 安全打码预览 |
|---|---|---|
| `[[ADDRESS_01]]` | `ADDRESS` | `北京***号楼` |
| `[[BANK_CARD_01]]` | `BANK_CARD` | `622**********012` |
| `[[COMPANY_01]]` | `COMPANY` | `星澜***公司` |
| `[[COMPANY_02]]` | `COMPANY` | `No***c.` |
| `[[EMAIL_01]]` | `EMAIL` | `li***@example.test` |
| `[[EMAIL_02]]` | `EMAIL` | `ch***@example.test` |
| `[[ID_CARD_01]]` | `ID_CARD` | `110************016` |
| `[[PERSON_01]]` | `PERSON` | `陈**` |
| `[[PERSON_02]]` | `PERSON` | `林**` |
| `[[PHONE_01]]` | `PHONE` | `138*****001` |
| `[[PHONE_02]]` | `PHONE` | `139*****002` |
| `[[PLATE_01]]` | `PLATE` | `京A***12` |
| `[[USCC_01]]` | `USCC` | `911************455` |

#### 3. 风险提醒与未验证说明

- **`合同含公章图片.docx` (`WARN`)**: DOCX contains 1 embedded media file(s) (word/media/seal.png); image pixels (e.g., scanned signatures/seals) are NOT redacted by text processing — visually inspect before external upload.
- **`体检报告扫描件.pdf` (`UNVERIFIED` / `SCANNED_OR_BINARY_PDF`)**: PDF binary/scanned pages require verified local OCR + raster redaction; refusing to certify safe with text-only redaction.

#### 4. 发给外部 AI 时推荐附带的占位符保护提示词

```text
请严格原样保留文档中的所有双中括号占位符（如 [[COMPANY_01]]、[[PERSON_01]]、[[PHONE_01]]），不要翻译、改写、拆分、删除括号或编造新编号。
```

---

### 场景 4：外发前独立二次复检（`audit` 拦截原件、放行脱敏件）

### 外发前文档隐私残留二次审计报告

- **最终结论 (Verdict)**: `FAIL` — 失败 / 拦截 (FAIL)
- **执行时间**: `2027-01-01 16:22:09 +0800` (`2027-01-01T08:22:09Z`)

#### 1. 独立隐私残留复检明细

| 文件 | 状态 | 原因 / 残留数量 |
|---|---|---|
| `线上报错日志与配置.txt` | **FAIL** | Vault泄漏 10 处，检测残留 9 处 |
| `线上报错日志与配置.redacted.txt` | **PASS** | 0 残留 (CLEAN) |

---

## 第二部分：自动化脚本回归测试结果

```text
test_ai_edited_reply_restore_detects_mangled_and_unknown_placeholders (test_redact_restore.TestLocalDocRedactRestore.test_ai_edited_reply_restore_detects_mangled_and_unknown_placeholders) ... ok
test_cross_file_redaction_roundtrip_and_zero_raw_report_leak (test_redact_restore.TestLocalDocRedactRestore.test_cross_file_redaction_roundtrip_and_zero_raw_report_leak) ... ok
test_fail_closed_scanned_pdf_and_embedded_media_warn (test_redact_restore.TestLocalDocRedactRestore.test_fail_closed_scanned_pdf_and_embedded_media_warn) ... ok
test_independent_audit_subcommand_blocks_raw_and_passes_redacted (test_redact_restore.TestLocalDocRedactRestore.test_independent_audit_subcommand_blocks_raw_and_passes_redacted) ... ok
test_mathematical_validators (test_redact_restore.TestLocalDocRedactRestore.test_mathematical_validators) ... ok
test_vault_inside_shareable_out_dir_triggers_warning (test_redact_restore.TestLocalDocRedactRestore.test_vault_inside_shareable_out_dir_triggers_warning) ... ok
test_windows_powershell_wrapper_and_installer_with_chinese_spaces (test_redact_restore.TestLocalDocRedactRestore.test_windows_powershell_wrapper_and_installer_with_chinese_spaces) ... ok

----------------------------------------------------------------------
Ran 7 tests in 2.570s

OK
```
