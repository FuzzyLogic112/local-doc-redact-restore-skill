# local-doc-redact-restore-skill

当前发布版本：**v0.1.1**。

![本地文档一键双向脱敏与还原封面](docs/cover.png)

> **100% 本地离线、零第三方依赖**的可安装 Agent Skill（Python + PowerShell）：把你的**合同（`.docx`）、工资/报销表（GBK/UTF-8 `.csv` / `.xlsx`）、报错日志、客户名单、备忘录**在发给外部 AI 或分享给他人前，先在本地一键脱敏为稳定占位符（如 `[[COMPANY_01]]`、`[[PERSON_01]]`、`[[PHONE_01]]`），附带**二次防漏审报告**；等 AI 修改、润色或分析完毕后，**本地一键精准还原回真实信息**，并自动揪出 AI 改坏或编造的占位符。

---

## 为什么做这个 Skill？（解决大众用 AI 最大的隐私卡点）

日常使用大模型时，几乎所有人都会卡在同一个矛盾里：
- 想让 AI 帮你审合同、分析工资/报销明细、整理客户名单、排查带密钥的生产报错日志；
- 但直接复制粘贴会把**真实姓名、身份证号、手机号、银行卡号、公司名称、API Key**全部传给云端模型；
- 手动查找替换又极易漏掉 Word 页眉页脚、拆分的 XML 词段、作者元数据或 GBK 编码乱码，而且等 AI 改完后还要手动逐个改回真名。

本 Skill 将整个流程固化为**“零暴露前置脱敏 → 安全发给任意 AI → 本地一键校验还原”**的标准闭环：

1. **零暴露前置纪律**：严格禁止 Agent 在脱敏前调用 `read_file`/`cat` 读取原件，先在本地脚本内存中完成脱敏，原文件全程只读、零改动。
2. **零外部依赖、开箱即用**：纯 Python 3.9+ 标准库实现（**无需安装 500MB+ spaCy / Presidio / Torch / Docker**），Windows / macOS / Linux 全平台即装即用。
3. **中英双语 + 数学校验防误杀**：
   - 中国居民身份证号（**GB 11643-1999 校验码 + 出生日期校验**）
   - 统一社会信用代码（**GB 32100-2015 MOD 31 校验**）
   - 银行卡 / 信用卡号（**ISO/IEC 7812 常见卡段 + Luhn 校验**，不误杀 `20260101...` 这类 18 位普通订单号）
   - 手机号 / 固话 / 国际号码 / 邮箱 / 车牌号 / 美国 SSN / IP 地址 / 常见密钥（`sk-`、`ghp_`、`AKIA`、`AIza`、JWT、PEM 私钥、含密码数据库 DSN）
   - 合同甲乙方公司名、标签后人名与住址、自定义敏感词（`--term` / `--rules`），以及 **CSV 敏感列自动跨文件共享占位符**（把 `薪资表_GBK.csv` 和 `劳动合同.docx` 一起脱敏时，同一员工和公司在两份文件里自动获得完全一致的 `[[PERSON_01]]` / `[[COMPANY_01]]`）。
4. **真正的 Office 格式支持（纯标准库）**：
   - **Word (`.docx`)**：覆盖正文、表格、文本框、页眉、页脚、批注、脚注及 `docProps/core.xml` 作者元数据，**自动合并 Word 拆分的 `<w:r><w:t>` XML 碎片**并尽量保留未命中文字的格式；图片等未验证内容拒绝外发。
   - **Excel (`.xlsx`)**：覆盖 `sharedStrings`、`inlineStr` 与元数据，**保留普通公式与数值；字符串公式、文本缓存和敏感数值拒绝放行**。
   - **CSV / TSV**：自动识别 UTF-8 / UTF-8-BOM / **Windows GBK & GB18030**，杜绝中文乱码。
5. **Fail-Closed 诚实安全门禁**：对**扫描件 PDF、图片（PNG/JPG）、加密 Office、旧版 `.doc`/`.xls`、压缩包**绝不虚报“0 命中 = 安全”，一律诚实拦截并标记 `UNVERIFIED`。
6. **AI 改写稿智能还原**：还原外部 AI 修改后的文档时，自动检测 AI 误改的畸变占位符（如全角 `【COMPANY_01】`、单括号 `[company_01]`，支持 `--fix-mangled` 安全恢复）以及 AI 幻觉编造的未知占位符（如 `[[PERSON_99]]`）。

---

## 近似开源项目调研与本项目补齐的缺口

开工前对 GitHub 现有同类 Skill 进行了源码与许可证实查：

| 近似项目 | 许可证 | 原项目定位与现状 | 本项目借鉴点 | 本项目补齐的缺口 |
|---|---|---|---|---|
| [ARegalado1/presidio-pii-skill](https://github.com/ARegalado1/presidio-pii-skill) | MIT | 基于 Microsoft Presidio + spaCy（`en_core_web_lg`）的本地 PII 清洗/还原代理与 CLI | 借鉴其 Fail-Closed 与 Vault 隔离原则 | 需下载数百 MB 英文 NLP 模型/依赖、偏英文语境；本项目**零外部依赖开箱即用**，原生覆盖中文身份证/统一信用代码/Luhn 银行卡校验、GBK CSV、纯标准库 `.docx`/`.xlsx` 往返编辑与 AI 畸变/幻觉占位符体检 |
| [rasyidialwee/hermes-file-redactor-skill](https://github.com/rasyidialwee/hermes-file-redactor-skill) | MIT | Hermes Agent 单向本地文件脱敏 Skill（PyYAML + 马来西亚规则） | 借鉴其“禁止 Agent 先 `read_file` 原件”的零暴露协作规则与未支持格式 Fail-Closed 思路 | 原项目**仅支持单向脱敏，明确不支持还原**且面向马来西亚场景；本项目补齐**跨文件双向脱敏 ↔ AI 改写还原完整闭环**、中英文双语高准确检测与零明文 Markdown 审计报告 |
| [scholarly360/redact-pii-skill](https://github.com/scholarly360/redact-pii-skill) / [brikkoAI/brikko-pii-skill](https://github.com/brikkoAI/brikko-pii-skill) | MIT | 纯文本 PII 脱敏或俄语单语种掩码还原 | 参考其轻量 CLI 交互方式 | 缺少中英文通用校验器、缺少 `.docx`（拆分 run）/ `.xlsx` / GBK CSV 完整支持、缺少二次残留审计与嵌入图片告警 |

---

## 安装方式

### 方式一：Windows PowerShell 一键安装（推荐）

```powershell
git clone https://github.com/FuzzyLogic112/local-doc-redact-restore-skill.git
cd local-doc-redact-restore-skill

# 安装到通用跨运行时目录（%USERPROFILE%\.agents\skills\local-doc-redact-restore）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install-skill.ps1 -Target agents

# 或安装到 Claude Code（%USERPROFILE%\.claude\skills\...）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install-skill.ps1 -Target claude

# 或安装到 Antigravity（%USERPROFILE%\.gemini\config\skills\...）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install-skill.ps1 -Target antigravity
```

### 方式二：跨平台手动复制（macOS / Linux / Windows）

将仓库内的 `skills/local-doc-redact-restore/` 整个目录复制到客户端技能目录：
- 通用跨运行时：`~/.agents/skills/local-doc-redact-restore/`
- Claude Code：`~/.claude/skills/local-doc-redact-restore/`
- Antigravity：`~/.gemini/config/skills/local-doc-redact-restore/`

---

## 触发示例

安装后，直接用自然语言即可触发：

- **合同 + 工资表发给 AI 前脱敏**：
  > 我有一份 `劳动合同.docx` 和 `薪资表_GBK.csv`，不要直接读取原文，先在本地把姓名、公司名、身份证、手机号和银行卡号脱敏后给我脱敏版和审计报告，映射表留本地别放进输出目录。
- **收到 AI 修改稿后一键还原**：
  > 外部 AI 已经把 `AI审查修改稿.md` 改好了，请用本地 `.redact-vault/session.vault.json` 帮我一键还原回真实名称，顺便检查有没有 AI 改坏或瞎编的占位符。
- **外发前二次隐私复检**：
  > 帮我检查 `发给客户的方案.docx` 里是不是还残留手机号、邮箱、公司内部项目名或 API Key，给我一份零明文审计报告。
- **英文触发示例**：
  > Redact PII and secrets locally from `contract.docx` and `payroll.csv` before I paste them to an external LLM, keep the mapping vault local-only, and restore the AI's revised output afterward.

---

## 快速本地命令行演练（无需安装任何第三方包）

```powershell
# 1. 生成 100% 合成的中英文多格式测试样例（GBK CSV / DOCX / XLSX / TXT / 扫描 PDF）
python examples\synthetic-fixtures\build_fixtures.py --output-dir examples\synthetic-fixtures\dist

# 2. 多文件联合脱敏（映射库与可分享输出目录物理分离）
python skills\local-doc-redact-restore\scripts\redact_restore.py redact `
  examples\synthetic-fixtures\dist\薪资与报销表_GBK.csv `
  examples\synthetic-fixtures\dist\劳动合同与保密协议.docx `
  examples\synthetic-fixtures\dist\项目预算与客户名单.xlsx `
  examples\synthetic-fixtures\dist\线上报错日志与配置.txt `
  --out-dir examples\synthetic-fixtures\dist\redacted `
  --vault examples\synthetic-fixtures\dist\.redact-vault\session.vault.json `
  --rules examples\synthetic-fixtures\dist\custom_rules.json `
  --report examples\synthetic-fixtures\dist\redacted\audit-report.md

# 3. 收到 AI 处理结果后一键还原（支持 --fix-mangled 自动修复全角括号等轻微畸变）
python skills\local-doc-redact-restore\scripts\redact_restore.py restore `
  examples\synthetic-fixtures\dist\redacted\劳动合同与保密协议.redacted.docx `
  --out-dir examples\synthetic-fixtures\dist\restored `
  --vault examples\synthetic-fixtures\dist\.redact-vault\session.vault.json `
  --fix-mangled

# 4. 运行自动化回归测试（全量回归与 CLI 集成测试）
python -m unittest discover -s tests -v
```

查看旧版示例审计报告（新版默认隐藏文件名、路径与原值片段）：
- **[`reports/sample-redaction-audit-report.md`](reports/sample-redaction-audit-report.md)**

---

## 安全更新（Vault v2，重要兼容性说明）

- PASS 不是匿名化保证：规则检测无法理解所有人名、语境、复杂编码和业务秘密。外发前必须审查实际内容、文件名和接收范围。图片、外链、批注作者、复杂自定义数据、未支持部件、不能安全改动的公式及缓存拒绝认证。普通 Word/Excel 与普通数值公式仍支持。标准预览缩略图会从副本及其关系中移除，不随还原恢复（不修改原件正文）。
- 使用新的或空的输出目录、新报告、新映射库，映射库必须在输出目录外。显式复用同一次会话：--reuse-vault 旧文件 --vault 新文件；保留旧映射。默认拒绝既有输出、同名冲突、符号链接/目录联接和重复硬链接。副本经暂存和原子无覆盖发布，目标文件系统须支持硬链接（例如 NTFS、本地常见 Linux/macOS 文件系统）。操作时勿由其他程序编辑输入或目录。macOS 的系统临时目录可能通过 /var 映射到 /private/var，/tmp 也可能是系统别名；请在你信任且拥有的本地目录中运行（例如用户主目录下专用目录），或先用 pwd -P 确认其物理路径再显式传入。不要自动跟随不可信文件或目录的链接。映射库仍是明文，使用私密本地目录和加密磁盘保护。
- v2 占位符附随机会话标识，例如 [[SABCDEFGHIJKLMNOP_EMAIL_01]]，AI 必须保留整个标记；原文自带的占位符也会编码并在还原时原样恢复。v1 映射无法验证批次身份，新引擎拒绝读取。旧文档优先从原件用新版重新脱敏。若必须恢复旧 AI 改稿，保存旧映射和对应文档并确认所属批次，在隔离本地私密目录，用已知匹配的旧版本仅对副本还原，逐项人工核验后再用新版脱敏。旧工具结果不得直接外发；旧映射已被覆盖时，不能保证恢复。
- 退出码：0 仅 PASS；1 FAIL；2 WARN、UNVERIFIED 或路径/格式校验失败。任何非 PASS 的脱敏批次均不发布文档或映射。还原 WARN 仅为需检查的本地稿，不自动交付。报告仅含文件序号和统计，不包含原始路径或原值片段。
- CSV/TSV 按字段往返，正确处理引号、逗号、换行，统一输出 UTF-8，不承诺字节完全相同。DOCX 保留未命中文字的 run 格式，敏感替换跨度内样式可能变化；真实 Office/WPS 打开及公式计算仍需独立验收。

## 支持范围与安全边界

| 格式 / 场景 | 处理方式 | 状态结论 |
|---|---|---|
| `.json` | 结构化 JSON 字段级双向脱敏 + 同规则独立残留审计（语法损坏显式报 `JSON_PARSE_ERROR`） | `PASS` / `UNVERIFIED` / `FAIL` |
| `.env`（含纯 `.env` 点文件） / `.txt` / `.md` / `.log` / `.yaml` / `.xml` / `.html` | 双向变换 + 词边界防误伤（如 `Ann` 不误改 `Annual`；`secrets_only` 保留姓名等个人信息） | `PASS` / `FAIL` |
| `.csv` / `.tsv`（UTF-8 / UTF-8-BOM / **GBK / GB18030**） | 自动编码识别 + `redact` 与独立 `audit` 共用敏感列规则（独立 `audit` 不生成映射库） + 还原 | `PASS` / `UNVERIFIED` / `FAIL` |
| `.docx`（正文、表格、页眉页脚、批注、文本框、元数据、拆分 XML run） | 按 run 变换；图片/外链/未知组件禁止外发 | `PASS` / `UNVERIFIED` / `FAIL` |
| `.xlsx`（`sharedStrings`、`inlineStr`、元数据、公式保真） | 保留普通数值公式；图像、文本公式及未知组件禁止外发 | `PASS` / `UNVERIFIED` / `FAIL` |
| 扫描件 `.pdf`、图片（`.png`/`.jpg`）、加密 Office、`.doc`/`.xls`、`.zip` | **Fail-Closed 拦截**，拒绝虚报安全，建议先本地 OCR 或转换 | `UNVERIFIED` |

---

## 目录结构

```text
local-doc-redact-restore-skill/
├── skills/
│   └── local-doc-redact-restore/
│       ├── SKILL.md                               # 标准 Agent Skill 零暴露协作指令与门禁
│       ├── scripts/
│       │   ├── redact_restore.py                  # 零依赖双向脱敏、残留审计与还原核心引擎
│       │   └── Invoke-LocalRedact.ps1             # Windows PowerShell 5.1+ UTF-8/中文路径封装
│       └── references/
│           ├── detectors-and-formats.md           # 中英双语校验器、格式边界与自定义规则规范
│           └── report-and-vault-safety.md         # Vault 安全模型、四态结论与 AI 保护提示词
├── examples/
│   └── synthetic-fixtures/
│       ├── build_fixtures.py                      # 100% 合成多格式中英文测试夹具生成器
│       └── README.md
├── tests/
│   └── test_redact_restore.py                     # 跨平台单元与端到端回归测试套件
├── reports/
│   └── sample-redaction-audit-report.md           # 真实运行产出的零明文脱敏审计报告
├── scripts/
│   └── install-skill.ps1                          # Windows 一键安装脚本
├── docs/
│   └── cover.png                                  # 项目封面图
├── .github/workflows/ci.yml                       # Win / Linux / macOS 三端自动化 CI
├── .gitattributes
├── .gitignore
├── LICENSE                                        # MIT License
└── README.md
```

## License

[MIT License](LICENSE)
