#!/usr/bin/env python3
"""Comprehensive regression tests for local-doc-redact-restore-skill."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_SCRIPTS = REPO_ROOT / "skills" / "local-doc-redact-restore" / "scripts"
ENGINE_PY = SKILL_SCRIPTS / "redact_restore.py"
WRAPPER_PS1 = SKILL_SCRIPTS / "Invoke-LocalRedact.ps1"
INSTALL_PS1 = REPO_ROOT / "scripts" / "install-skill.ps1"
FIXTURES_DIR = REPO_ROOT / "examples" / "synthetic-fixtures"

sys.path.insert(0, str(SKILL_SCRIPTS))
sys.path.insert(0, str(FIXTURES_DIR))

import build_fixtures  # noqa: E402
import redact_restore as eng  # noqa: E402


def _read_docx_all_text(path: Path) -> str:
    parts = []
    with zipfile.ZipFile(path, "r") as zf:
        for name in sorted(zf.namelist()):
            low = name.lower()
            if low.endswith(".xml") and (
                low == "word/document.xml"
                or low.startswith("word/header")
                or low.startswith("word/footer")
                or low == "docprops/core.xml"
            ):
                xml = zf.read(name)
                parts.append(xml.decode("utf-8", errors="replace"))
                for para in ET.fromstring(xml).iter("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}p"):
                    parts.append("".join(t.text or "" for t in para.iter("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t")))
    return "\n".join(parts)


def _read_xlsx_all_text(path: Path) -> str:
    parts = []
    with zipfile.ZipFile(path, "r") as zf:
        for name in sorted(zf.namelist()):
            if name.lower().endswith(".xml"):
                parts.append(zf.read(name).decode("utf-8", errors="replace"))
    return "\n".join(parts)


class TestLocalDocRedactRestore(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="ldrr-tests-")
        # macOS may expose the system temporary directory as /var -> /private/var.
        # These fixtures are freshly created and owned by this test, so use their
        # physical path without weakening the production symlink guard.
        cls.tmp_root = Path(cls._tmp.name).resolve()
        cls.ds = build_fixtures.get_synthetic_dataset()
        cls.fixtures_dir = cls.tmp_root / "脱敏测试 样例目录"
        cls.fixture_paths = build_fixtures.build_all_fixtures(cls.fixtures_dir)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_mathematical_validators(self) -> None:
        # GB 11643-1999 Chinese ID
        self.assertTrue(eng.validate_cn_id_card(self.ds["id_1"]))
        tampered_id = self.ds["id_1"][:-1] + ("0" if self.ds["id_1"][-1] != "0" else "1")
        self.assertFalse(eng.validate_cn_id_card(tampered_id))
        # Ordinary 18-digit order reference must NOT pass Chinese ID validation
        self.assertFalse(eng.validate_cn_id_card("202601019999000123"))

        # GB 32100-2015 USCC
        self.assertTrue(eng.validate_uscc(self.ds["uscc_1"]))
        tampered_uscc = self.ds["uscc_1"][:-1] + ("0" if self.ds["uscc_1"][-1] != "0" else "1")
        self.assertFalse(eng.validate_uscc(tampered_uscc))

        # Luhn Bank Card
        self.assertTrue(eng.validate_luhn(self.ds["card_1"]))
        tampered_card = self.ds["card_1"][:-1] + str((int(self.ds["card_1"][-1]) + 1) % 10)
        self.assertFalse(eng.validate_luhn(tampered_card))
        self.assertFalse(eng.validate_luhn("0000000000000000"))

        # US SSN
        self.assertTrue(eng.validate_us_ssn("123-45-6789"))
        self.assertFalse(eng.validate_us_ssn("000-45-6789"))
        self.assertFalse(eng.validate_us_ssn("666-45-6789"))

    def test_cross_file_redaction_roundtrip_and_zero_raw_report_leak(self) -> None:
        out_dir = self.tmp_root / "输出 脱敏文档"
        vault_path = self.tmp_root / ".local-vault" / "session.vault.json"
        restore_dir = self.tmp_root / "输出 还原文档"

        inputs = [
            Path(self.fixture_paths["csv_gbk"]),
            Path(self.fixture_paths["docx_contract"]),
            Path(self.fixture_paths["xlsx_budget"]),
            Path(self.fixture_paths["txt_log"]),
        ]
        orig_hashes = {p.name: eng.sha256_file(p) for p in inputs}

        summary = eng.execute_redact_batch(
            inputs=inputs,
            out_dir=out_dir,
            vault_path=vault_path,
            mode="pii",
            custom_terms=[(self.ds["custom_project"], "PROJECT")],
        )
        self.assertEqual(summary["verdict"], "PASS", json.dumps(summary, ensure_ascii=False, indent=2))
        self.assertTrue(vault_path.is_file())

        # 1. Verify original files were NEVER modified
        for p in inputs:
            self.assertEqual(eng.sha256_file(p), orig_hashes[p.name])

        # 2. Verify NO sensitive value remains in ANY redacted file
        red_csv = (out_dir / "薪资与报销表_GBK.redacted.csv").read_text(encoding="utf-8")
        red_docx_xml = _read_docx_all_text(out_dir / "劳动合同与保密协议.redacted.docx")
        red_xlsx_xml = _read_xlsx_all_text(out_dir / "项目预算与客户名单.redacted.xlsx")
        red_txt = (out_dir / "线上报错日志与配置.redacted.txt").read_text(encoding="utf-8")

        sensitive_values = [
            self.ds["person_1"], self.ds["person_2"], self.ds["person_en"],
            self.ds["company_cn"], self.ds["company_en"],
            self.ds["phone_1"], self.ds["phone_2"],
            self.ds["id_1"], self.ds["id_2"],
            self.ds["card_1"], self.ds["card_2"],
            self.ds["email_1"], self.ds["email_2"],
            self.ds["uscc_1"], self.ds["address_1"],
            self.ds["secret_openai"], self.ds["secret_gh"], self.ds["secret_dsn"],
            self.ds["custom_project"],
        ]
        combined_redacted = "\n".join([red_csv, red_docx_xml, red_xlsx_xml, red_txt])
        for secret in sensitive_values:
            self.assertNotIn(secret, combined_redacted, f"Sensitive value leaked: {secret}")

        # 3. Verify non-PII 18-digit order reference & loopback 127.0.0.1 stayed intact!
        self.assertIn("202601019999000123", red_csv)
        self.assertIn("202601019999000123", red_txt)
        self.assertIn("127.0.0.1", red_txt)
        # Verify XLSX formula preserved!
        self.assertIn("SUM(D2:D2)", red_xlsx_xml)

        # 4. Verify unified placeholder consistency across CSV, DOCX, XLSX
        vault = eng.RedactionVault.load(vault_path)
        comp_tok = vault.value_to_token[self.ds["company_cn"]]
        person1_tok = vault.value_to_token[self.ds["person_1"]]
        self.assertIn(comp_tok, red_csv)
        self.assertIn(comp_tok, red_docx_xml)
        self.assertIn(comp_tok, red_xlsx_xml)
        self.assertIn(person1_tok, red_csv)
        self.assertIn(person1_tok, red_docx_xml)
        self.assertIn(person1_tok, red_xlsx_xml)

        # 5. Verify Markdown report NEVER leaks raw sensitive values
        md_report = eng.render_markdown_report(summary)
        for secret in sensitive_values:
            self.assertNotIn(secret, md_report, f"Raw PII leaked into Markdown report: {secret}")

        # 6. Round-trip restore across all 4 formats
        redacted_files = [
            out_dir / "薪资与报销表_GBK.redacted.csv",
            out_dir / "劳动合同与保密协议.redacted.docx",
            out_dir / "项目预算与客户名单.redacted.xlsx",
            out_dir / "线上报错日志与配置.redacted.txt",
        ]
        restore_summary = eng.execute_restore_batch(
            inputs=redacted_files,
            out_dir=restore_dir,
            vault_path=vault_path,
        )
        self.assertEqual(restore_summary["verdict"], "PASS")

        restored_txt = (restore_dir / "线上报错日志与配置.restored.txt").read_text(encoding="utf-8")
        orig_txt = Path(self.fixture_paths["txt_log"]).read_text(encoding="utf-8")
        self.assertEqual(restored_txt, orig_txt)

        restored_docx_xml = _read_docx_all_text(restore_dir / "劳动合同与保密协议.restored.docx")
        self.assertIn(self.ds["phone_1"], restored_docx_xml)
        self.assertIn(self.ds["id_1"], restored_docx_xml)
        self.assertIn(self.ds["company_cn"], restored_docx_xml)
        self.assertIn(self.ds["address_1"], restored_docx_xml)

        restored_xlsx_xml = _read_xlsx_all_text(restore_dir / "项目预算与客户名单.restored.xlsx")
        self.assertIn(self.ds["company_cn"], restored_xlsx_xml)
        self.assertIn(self.ds["person_en"], restored_xlsx_xml)
        self.assertIn("SUM(D2:D2)", restored_xlsx_xml)

    def test_ai_edited_reply_restore_detects_mangled_and_unknown_placeholders(self) -> None:
        out_dir = self.tmp_root / "ai-flow-redacted"
        vault_path = self.tmp_root / ".vault-ai-flow" / "ai.vault.json"
        eng.execute_redact_batch(
            inputs=[Path(self.fixture_paths["docx_contract"])],
            out_dir=out_dir,
            vault_path=vault_path,
            custom_terms=[(self.ds["custom_project"], "PROJECT")],
        )
        vault = eng.RedactionVault.load(vault_path)
        comp_tok = vault.value_to_token[self.ds["company_cn"]]
        person_tok = vault.value_to_token[self.ds["person_1"]]
        comp_inner = comp_tok.strip("[]")

        # Simulate external AI returning review comments:
        # - valid placeholder {person_tok}
        # - mangled fullwidth bracket placeholder 【{comp_inner}】
        # - hallucinated unknown placeholder [[PERSON_99]]
        ai_reply = self.tmp_root / "ai_reviewed_reply.md"
        ai_reply.write_text(
            f"审查意见：\n"
            f"1. 建议明确 {person_tok} 的竞业补偿标准。\n"
            f"2. 请 【{comp_inner}】 补充盖章生效条款。\n"
            f"3. 抄送给 [[PERSON_99]] 备案。\n",
            encoding="utf-8",
        )

        # Without --fix-mangled: flags WARN with both mangled & unknown
        res1 = eng.execute_restore_batch(
            inputs=[ai_reply],
            out_dir=self.tmp_root / "ai-restored-strict",
            vault_path=vault_path,
            fix_mangled=False,
        )
        self.assertEqual(res1["verdict"], "WARN")
        st1 = res1["files"][0]["stats"]
        self.assertTrue(st1["mangled_tokens"])
        self.assertIn("[[PERSON_99]]", st1["unknown_tokens"])

        # With --fix-mangled: recovers 【COMPANY_01】 cleanly while still flagging [[PERSON_99]]
        res2 = eng.execute_restore_batch(
            inputs=[ai_reply],
            out_dir=self.tmp_root / "ai-restored-fixed",
            vault_path=vault_path,
            fix_mangled=True,
        )
        self.assertEqual(res2["verdict"], "WARN")
        restored_md = (self.tmp_root / "ai-restored-fixed" / "ai_reviewed_reply.restored.md").read_text(encoding="utf-8")
        self.assertIn(self.ds["person_1"], restored_md)
        self.assertIn(self.ds["company_cn"], restored_md)
        self.assertIn("[[PERSON_99]]", restored_md)

    def test_fail_closed_scanned_pdf_and_embedded_media_warn(self) -> None:
        # Scanned PDF -> UNVERIFIED
        res_pdf = eng.execute_redact_batch(
            inputs=[Path(self.fixture_paths["pdf_scanned"])],
            out_dir=self.tmp_root / "out-pdf",
            vault_path=self.tmp_root / ".vault-pdf" / "pdf.vault.json",
        )
        self.assertEqual(res_pdf["verdict"], "UNVERIFIED")
        self.assertEqual(res_pdf["files"][0]["reason_code"], "SCANNED_OR_BINARY_PDF")
        self.assertIsNone(res_pdf["files"][0]["output"])

        # DOCX with embedded seal image -> UNVERIFIED and no external file
        res_media = eng.execute_redact_batch(
            inputs=[Path(self.fixture_paths["docx_with_media"])],
            out_dir=self.tmp_root / "out-media",
            vault_path=self.tmp_root / ".vault-media" / "media.vault.json",
        )
        self.assertEqual(res_media["verdict"], "UNVERIFIED")
        self.assertEqual(res_media["files"][0]["reason_code"], "OOXML_CONTENT_UNVERIFIED")
        self.assertIsNone(res_media["files"][0]["output"])

    def test_vault_inside_shareable_out_dir_refuses_write(self) -> None:
        shared_dir = self.tmp_root / "shared-out"
        with self.assertRaises(ValueError):
            eng.execute_redact_batch(
                inputs=[Path(self.fixture_paths["txt_log"])],
                out_dir=shared_dir,
                vault_path=shared_dir / "accidentally_inside.vault.json",
            )
        self.assertFalse(shared_dir.exists())

    def test_independent_audit_subcommand_blocks_raw_and_passes_redacted(self) -> None:
        # Raw log file must FAIL audit (exit code 1)
        p_raw = subprocess.run(
            [sys.executable, str(ENGINE_PY), "audit", self.fixture_paths["txt_log"]],
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(p_raw.returncode, 1)

        # Redacted log file must PASS audit (exit code 0)
        out_dir = self.tmp_root / "audit-pass-out"
        vault_path = self.tmp_root / ".vault-audit" / "v.json"
        eng.execute_redact_batch(
            inputs=[Path(self.fixture_paths["txt_log"])],
            out_dir=out_dir,
            vault_path=vault_path,
            custom_terms=[(self.ds["custom_project"], "PROJECT")],
        )
        p_clean = subprocess.run(
            [
                sys.executable,
                str(ENGINE_PY),
                "audit",
                str(out_dir / "线上报错日志与配置.redacted.txt"),
                "--vault",
                str(vault_path),
            ],
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(p_clean.returncode, 0)

    @unittest.skipUnless(sys.platform == "win32", "Windows PowerShell wrapper & installer tests")
    def test_windows_powershell_wrapper_and_installer_with_chinese_spaces(self) -> None:
        cn_out = self.tmp_root / "中文 空格 脱敏输出"
        cn_vault = self.tmp_root / "中文 空格 本地映射" / "session.vault.json"
        cn_rep = self.tmp_root / "中文 空格 脱敏输出" / "audit.md"

        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(WRAPPER_PS1),
                "-Action",
                "redact",
                "-Inputs",
                self.fixture_paths["docx_contract"],
                "-OutDir",
                str(cn_out),
                "-Vault",
                str(cn_vault),
                "-Rules",
                self.fixture_paths["rules_json"],
                "-Report",
                str(cn_rep),
            ],
            capture_output=True,
            timeout=45,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
        self.assertTrue((cn_out / "劳动合同与保密协议.redacted.docx").is_file())
        self.assertTrue(cn_rep.is_file())

        # Test skill installer to custom path
        install_dest = self.tmp_root / "skill-install-check" / "local-doc-redact-restore"
        p_ins = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(INSTALL_PS1),
                "-Target",
                "custom",
                "-Destination",
                str(install_dest),
                "-Force",
            ],
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(p_ins.returncode, 0, p_ins.stderr.decode("utf-8", errors="replace"))
        self.assertTrue((install_dest / "SKILL.md").is_file())
        self.assertTrue((install_dest / "scripts" / "redact_restore.py").is_file())


if __name__ == "__main__":
    unittest.main(verbosity=2)
