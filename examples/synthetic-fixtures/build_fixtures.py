#!/usr/bin/env python3
"""Deterministically build 100% synthetic bilingual test fixtures for local-doc-redact-restore-skill.

Every name, company, ID card, USCC, bank card, phone, email, and API key is
mathematically constructed synthetic test data (never real personal or company data).

Generates:
1. 劳动合同与保密协议.docx    (DOCX with split XML runs, header/footer, table, core.xml metadata)
2. 合同含公章图片.docx        (DOCX with embedded word/media/seal.png to test WARN alert)
3. 薪资与报销表_GBK.csv       (Windows GBK-encoded CSV for cross-file entity seeding)
4. 项目预算与客户名单.xlsx    (OOXML XLSX with sharedStrings, inlineStr, formula, core.xml metadata)
5. 线上报错日志与配置.txt     (Text/log with synthetic secrets, JWT, DB DSN, SSN, IP, custom term)
6. 体检报告扫描件.pdf         (Minimal image-only binary PDF to verify fail-closed UNVERIFIED gate)
7. custom_rules.json          (Sample custom terms configuration)
"""

from __future__ import annotations

import argparse
import json
import sys
import zipfile
from pathlib import Path
from typing import Dict


FIXED_ZIP_DATE = (2026, 1, 1, 0, 0, 0)


def make_synthetic_cn_id(prefix17: str) -> str:
    weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    check_map = "10X98765432"
    total = sum(int(prefix17[i]) * weights[i] for i in range(17))
    return prefix17 + check_map[total % 11]


def make_synthetic_uscc(prefix17: str) -> str:
    alphabet = "0123456789ABCDEFGHJKLMNPQRTUWXY"
    weights = [1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28]
    total = sum(alphabet.index(prefix17[i]) * weights[i] for i in range(17))
    return prefix17 + alphabet[(31 - (total % 31)) % 31]


def make_synthetic_luhn_card(prefix15: str) -> str:
    total = 0
    for idx, ch in enumerate(reversed(prefix15 + "0")):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    check = (10 - (total % 10)) % 10
    return prefix15 + str(check)


def get_synthetic_dataset() -> Dict[str, str]:
    id1 = make_synthetic_cn_id("11010119920518001")
    id2 = make_synthetic_cn_id("31010419950824002")
    uscc1 = make_synthetic_uscc("91110108MA0012345")
    card1 = make_synthetic_luhn_card("622202100100001")
    card2 = make_synthetic_luhn_card("622848001000002")
    return {
        "company_cn": "星澜智算科技有限公司",
        "company_en": "Northstar Cloud Inc.",
        "person_1": "林清河",
        "person_2": "陈慕白",
        "person_en": "Alex Mercer",
        "phone_1": "13800138001",
        "phone_2": "13900139002",
        "email_1": "lin.qinghe@example.test",
        "email_2": "chen.mubai@example.test",
        "address_1": "北京市海淀区中关村示范路88号院3号楼",
        "id_1": id1,
        "id_2": id2,
        "uscc_1": uscc1,
        "card_1": card1,
        "card_2": card2,
        "ssn_1": "123-45-6789",
        "ip_1": "10.24.18.92",
        "plate_1": "京AD88012",
        "secret_openai": "sk-proj-syntheticTESTkey0123456789ABCDEF",
        "secret_gh": "ghp_SyntheticDemoToken0123456789ABCD",
        "secret_dsn": "postgres://svc_demo:SynthPass9876!@10.24.18.92:5432/payroll",
        "custom_project": "ProjectAurora",
    }


def _write_zip(path: Path, entries: Dict[str, bytes]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(entries.keys()):
            info = zipfile.ZipInfo(name, date_time=FIXED_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, entries[name])


def build_docx_fixture(path: Path, ds: Dict[str, str], include_media: bool = False) -> None:
    # Deliberately split phone_1 and id_1 across multiple <w:r><w:t> runs to test split-run handling!
    p1_a, p1_b = ds["phone_1"][:5], ds["phone_1"][5:]
    id1_a, id1_b = ds["id_1"][:8], ds["id_1"][8:]

    document_xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>劳动合同与保密协议（合成测试样例）</w:t></w:r></w:p>
    <w:p><w:r><w:t>甲方（用人单位）：{ds['company_cn']}（统一社会信用代码：{ds['uscc_1']}）</w:t></w:r></w:p>
    <w:p><w:r><w:t>法定代表人：{ds['person_2']}；海外关联方：{ds['company_en']}</w:t></w:r></w:p>
    <w:p><w:r><w:t>乙方（员工）：{ds['person_1']}，联系邮箱：{ds['email_1']}</w:t></w:r></w:p>
    <w:p>
      <w:r><w:t>联系电话：</w:t></w:r>
      <w:r><w:t>{p1_a}</w:t></w:r>
      <w:r><w:t>{p1_b}</w:t></w:r>
      <w:r><w:t>；身份证号：</w:t></w:r>
      <w:r><w:t>{id1_a}</w:t></w:r>
      <w:r><w:t>{id1_b}</w:t></w:r>
    </w:p>
    <w:p><w:r><w:t>通讯地址：{ds['address_1']}</w:t></w:r></w:p>
    <w:p><w:r><w:t>核心项目代号：{ds['custom_project']}；员工 {ds['person_1']} 须在离职后 12 个月内履行保密义务。</w:t></w:r></w:p>
    <w:tbl>
      <w:tr>
        <w:tc><w:p><w:r><w:t>薪资发放银行卡</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>{ds['card_1']}</w:t></w:r></w:p></w:tc>
      </w:tr>
      <w:tr>
        <w:tc><w:p><w:r><w:t>紧急联系人</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>联系人：{ds['person_2']}（{ds['phone_2']}）</w:t></w:r></w:p></w:tc>
      </w:tr>
    </w:tbl>
  </w:body>
</w:document>
"""

    header_xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:p><w:r><w:t>{ds['company_cn']} — 内部机密人事合同</w:t></w:r></w:p>
</w:hdr>
"""

    footer_xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:p><w:r><w:t>联系法务：{ds['email_2']} | 车牌登记：{ds['plate_1']}</w:t></w:r></w:p>
</w:ftr>
"""

    core_xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
  xmlns:dc="http://purl.org/dc/elements/1.1/">
  <dc:creator>{ds['person_2']}</dc:creator>
  <cp:lastModifiedBy>{ds['person_1']}</cp:lastModifiedBy>
</cp:coreProperties>
"""

    content_types = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="png" ContentType="image/png"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/header1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>
  <Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
</Types>
"""

    rels_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
</Relationships>
"""

    entries: Dict[str, bytes] = {
        "[Content_Types].xml": content_types.encode("utf-8"),
        "_rels/.rels": rels_xml.encode("utf-8"),
        "word/document.xml": document_xml.encode("utf-8"),
        "word/header1.xml": header_xml.encode("utf-8"),
        "word/footer1.xml": footer_xml.encode("utf-8"),
        "docProps/core.xml": core_xml.encode("utf-8"),
    }
    if include_media:
        # 1x1 valid transparent PNG bytes representing a scanned stamp image
        tiny_png = (
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
            b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\rIDATx\x9cc`\x00"
            b"\x00\x00\x02\x00\x01H\xaf\xa4q\x00\x00\x00\x00IEND\xaeB`\x82"
        )
        entries["word/media/seal.png"] = tiny_png
    _write_zip(path, entries)


def build_xlsx_fixture(path: Path, ds: Dict[str, str]) -> None:
    shared_strings = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="6" uniqueCount="6">
  <si><t>客户公司</t></si>
  <si><t>联系人</t></si>
  <si><t>联系电话</t></si>
  <si><t>{ds['company_cn']}</t></si>
  <si><t>联系人：{ds['person_1']}</t></si>
  <si><t>{ds['phone_1']}</t></si>
</sst>
"""
    sheet1 = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="s"><v>0</v></c>
      <c r="B1" t="s"><v>1</v></c>
      <c r="C1" t="s"><v>2</v></c>
      <c r="D1" t="inlineStr"><is><t>预算金额</t></is></c>
    </row>
    <row r="2">
      <c r="A2" t="s"><v>3</v></c>
      <c r="B2" t="s"><v>4</v></c>
      <c r="C2" t="s"><v>5</v></c>
      <c r="D2"><v>128000</v></c>
    </row>
    <row r="3">
      <c r="A3" t="inlineStr"><is><t>{ds['company_en']}</t></is></c>
      <c r="B3" t="inlineStr"><is><t>Name: {ds['person_en']}</t></is></c>
      <c r="C3" t="inlineStr"><is><t>{ds['email_2']}</t></is></c>
      <c r="D3"><f>SUM(D2:D2)</f><v>128000</v></c>
    </row>
  </sheetData>
</worksheet>
"""
    workbook = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
  xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="预算与客户" sheetId="1" r:id="rId1"/></sheets>
</workbook>
"""
    core_xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
  xmlns:dc="http://purl.org/dc/elements/1.1/">
  <dc:creator>{ds['person_1']}</dc:creator>
</cp:coreProperties>
"""
    content_types = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
</Types>
"""
    rels_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
</Relationships>
"""
    wb_rels = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>
</Relationships>
"""
    _write_zip(
        path,
        {
            "[Content_Types].xml": content_types.encode("utf-8"),
            "_rels/.rels": rels_xml.encode("utf-8"),
            "xl/workbook.xml": workbook.encode("utf-8"),
            "xl/_rels/workbook.xml.rels": wb_rels.encode("utf-8"),
            "xl/sharedStrings.xml": shared_strings.encode("utf-8"),
            "xl/worksheets/sheet1.xml": sheet1.encode("utf-8"),
            "docProps/core.xml": core_xml.encode("utf-8"),
        },
    )


def build_all_fixtures(output_dir: Path) -> Dict[str, str]:
    output_dir.mkdir(parents=True, exist_ok=True)
    ds = get_synthetic_dataset()

    # 1. GBK-encoded Chinese payroll CSV (common Windows Excel export)
    csv_lines = [
        "姓名,公司名称,身份证号,手机号,银行卡号,电子邮箱,实发薪资,订单参考号",
        f"{ds['person_1']},{ds['company_cn']},{ds['id_1']},{ds['phone_1']},{ds['card_1']},{ds['email_1']},28500,202601019999000123",
        f"{ds['person_2']},{ds['company_cn']},{ds['id_2']},{ds['phone_2']},{ds['card_2']},{ds['email_2']},34200,202601019999000456",
    ]
    csv_path = output_dir / "薪资与报销表_GBK.csv"
    csv_path.write_bytes(("\r\n".join(csv_lines) + "\r\n").encode("gbk"))

    # 2. Clean DOCX contract with split XML runs, header, footer, table, core metadata
    docx_path = output_dir / "劳动合同与保密协议.docx"
    build_docx_fixture(docx_path, ds, include_media=False)

    # 3. DOCX with embedded image (seal.png) to test WARN behavior
    docx_media_path = output_dir / "合同含公章图片.docx"
    build_docx_fixture(docx_media_path, ds, include_media=True)

    # 4. OOXML XLSX workbook
    xlsx_path = output_dir / "项目预算与客户名单.xlsx"
    build_xlsx_fixture(xlsx_path, ds)

    # 5. Incident log / config TXT with synthetic secrets + English & Chinese PII
    log_text = (
        f"# Incident Report — {ds['custom_project']}\n"
        f"Prepared by: {ds['person_en']} ({ds['email_1']})\n"
        f"Vendor: {ds['company_en']} / {ds['company_cn']}\n"
        f"Host IP: {ds['ip_1']} (loopback 127.0.0.1 should stay readable in default mode)\n"
        f"SSN Sample: {ds['ssn_1']}\n"
        f"OPENAI_API_KEY={ds['secret_openai']}\n"
        f"GITHUB_TOKEN={ds['secret_gh']}\n"
        f"DATABASE_URL={ds['secret_dsn']}\n"
        f"Order Non-PII Reference: 202601019999000123\n"
    )
    log_path = output_dir / "线上报错日志与配置.txt"
    log_path.write_text(log_text, encoding="utf-8")

    # 6. Minimal binary/scanned PDF fixture (fail-closed UNVERIFIED test)
    pdf_path = output_dir / "体检报告扫描件.pdf"
    pdf_path.write_bytes(
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >> endobj\n"
        b"%%EOF\n"
    )

    # 7. Custom terms rules file
    rules_path = output_dir / "custom_rules.json"
    rules_path.write_text(
        json.dumps(
            {
                "custom_terms": [
                    {"value": ds["custom_project"], "category": "PROJECT"},
                ]
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    return {
        "output_dir": str(output_dir.resolve()),
        "csv_gbk": str(csv_path.resolve()),
        "docx_contract": str(docx_path.resolve()),
        "docx_with_media": str(docx_media_path.resolve()),
        "xlsx_budget": str(xlsx_path.resolve()),
        "txt_log": str(log_path.resolve()),
        "pdf_scanned": str(pdf_path.resolve()),
        "rules_json": str(rules_path.resolve()),
    }


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    parser = argparse.ArgumentParser(description="Build synthetic bilingual redaction test fixtures.")
    parser.add_argument(
        "--output-dir",
        default=str(Path(__file__).resolve().parent / "dist"),
        help="Target output directory for generated synthetic fixtures.",
    )
    args = parser.parse_args(argv)
    info = build_all_fixtures(Path(args.output_dir))
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
