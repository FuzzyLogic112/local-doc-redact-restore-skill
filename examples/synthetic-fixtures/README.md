# Synthetic Bilingual Fixtures (`examples/synthetic-fixtures`)

本目录包含 `build_fixtures.py`，用于确定性地生成 **100% 合成** 的中英文日常文档样例（所有身份证号、统一社会信用代码、银行卡号均由数学校验位公式现场生成，所有人名、公司名与密钥均为虚构样例，零真实个人信息）。

## 生成样例

```powershell
python examples\synthetic-fixtures\build_fixtures.py --output-dir examples\synthetic-fixtures\dist
```

## 样例清单与测试目的

| 文件 | 格式 / 特征 | 测试重点 |
|---|---|---|
| `薪资与报销表_GBK.csv` | Windows GBK 编码 CSV | 中文编码自动识别防乱码 + 敏感列自动提取并跨文件共享占位符 |
| `劳动合同与保密协议.docx` | OOXML Word（含拆分 `<w:r><w:t>`、页眉页脚、表格、作者元数据） | 验证 Word 拆词不漏网、排版保真与无损还原 |
| `合同含公章图片.docx` | 含 `word/media/seal.png` 嵌入图片 | 验证引擎不隐瞒图片盲区，输出 `WARN` 提示人工复核印章/签名 |
| `项目预算与客户名单.xlsx` | OOXML Excel（含 `sharedStrings`、`inlineStr`、公式与元数据） | 验证公式不被破坏且文本单元格完整双向脱敏/还原 |
| `线上报错日志与配置.txt` | 混合密钥与中英文 PII + 普通18位订单号 | 验证 API Key/DSN/SSN/IP 脱敏、自定义词规则以及不误杀普通订单号 |
| `体检报告扫描件.pdf` | 扫描/二进制 PDF | 验证 Fail-Closed 门禁：拒绝虚报安全，标记 `UNVERIFIED` |
