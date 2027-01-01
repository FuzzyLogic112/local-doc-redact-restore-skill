"""Independent CLI regressions for synthetic business documents; stdlib only."""
import csv
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from test_redact_restore import ENGINE_PY, build_fixtures

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
X = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


class SafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        # Common macOS TMPDIR is physical when resolved, and fixture directory is ours.
        self.root = Path(self.tmp.name).resolve()
        self.counter = 0

    def tearDown(self):
        self.tmp.cleanup()

    def file(self, name, data, enc="utf8"):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data.encode(enc))
        return p

    def cli(self, *args, expect=0, report=True):
        self.counter += 1
        jp = self.root / f"report{self.counter}.json"
        argv = [sys.executable, str(ENGINE_PY), *map(str, args)]
        if report:
            argv += ["--json-out", str(jp)]
        r = subprocess.run(argv, capture_output=True, timeout=30)
        self.assertEqual(r.returncode, expect, (r.stdout, r.stderr))
        return json.loads(jp.read_text(encoding="utf8")) if jp.exists() else None

    def redact(self, f, tag, expect=0, *extra):
        return self.cli("redact", f, "--out-dir", self.root/tag, "--vault", self.root/(tag+".json"), *extra, expect=expect)

    def replace_part(self, src, dest, updates):
        with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dest, "w") as zout:
            for info in zin.infolist():
                data = updates.pop(info.filename, None)
                zout.writestr(info.filename, data if data is not None else zin.read(info))
            for name, data in updates.items():
                zout.writestr(name, data)

    def fixture(self, suffix):
        p = self.root / ("base." + suffix)
        ds = build_fixtures.get_synthetic_dataset()
        if suffix == "docx":
            build_fixtures.build_docx_fixture(p, ds)
        else:
            build_fixtures.build_xlsx_fixture(p, ds)
        return p

    def test_office_comment_author_and_external_relationship_never_pass(self):
        src = self.fixture("docx")
        dest = self.root / "comments.docx"
        self.replace_part(src, dest, {
            "word/comments.xml": f'<w:comments xmlns:w="{W[1:-1]}"><w:comment w:author="qa@example.invalid"><w:p><w:r><w:t>Note</w:t></w:r></w:p></w:comment></w:comments>',
            "word/_rels/document.xml.rels": '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="mailto:qa@example.invalid" TargetMode="External"/></Relationships>'
        })
        self.assertEqual(self.redact(dest, "word", 2)["verdict"], "UNVERIFIED")
        self.assertFalse((self.root/"word").exists())
        self.assertEqual(self.cli("audit", dest, expect=2)["verdict"], "UNVERIFIED")

    def test_excel_numeric_contact_and_formula_cache(self):
        src = self.fixture("xlsx")
        dest = self.root / "payroll.xlsx"
        # Only numeric phone first: actual workbook XML audit detects it.
        self.replace_part(src, dest, {"xl/worksheets/sheet1.xml": f'<worksheet xmlns="{X[1:-1]}"><sheetData><row r="1"><c r="A1"><v>19900000001</v></c></row></sheetData></worksheet>'})
        self.assertEqual(self.redact(dest, "numeric", 1)["verdict"], "FAIL")
        self.assertFalse((self.root/"numeric").exists())
        self.assertEqual(self.cli("audit", dest, expect=1)["verdict"], "FAIL")
        formula = self.root/"formula.xlsx"
        self.replace_part(src, formula, {"xl/worksheets/sheet1.xml": f'<worksheet xmlns="{X[1:-1]}"><sheetData><row><c t="str"><f>"qa@example.invalid"</f><v>qa@example.invalid</v></c></row></sheetData></worksheet>'})
        self.assertEqual(self.redact(formula,"formula",2)["verdict"],"UNVERIFIED")
        self.assertEqual(self.cli("audit",formula,expect=2)["verdict"],"UNVERIFIED")

    def test_unknown_part_and_images_consistent(self):
        p = self.root/"seal.docx"
        build_fixtures.build_docx_fixture(p, build_fixtures.get_synthetic_dataset(), True)
        self.redact(p,"image",2)
        self.cli("audit",p,expect=2)
        self.assertFalse((self.root/"image").exists())

    def test_restore_csv_quoted_multiline_both_encodings(self):
        expected = [["公司","项目"], ['合成,器材\n"甲"','测试']]
        for tag, encoding in [("gbk","gbk"),("u8","utf8")]:
            path = self.root/(tag+".csv")
            with path.open("w",encoding=encoding,newline="") as fh:
                csv.writer(fh).writerows(expected)
            self.redact(path,tag)
            self.cli("restore",self.root/tag/(tag+".redacted.csv"),"--out-dir",self.root/(tag+"rest"),"--vault",self.root/(tag+".json"))
            with (self.root/(tag+"rest")/(tag+".restored.csv")).open(encoding="utf8",newline="") as fh:
                self.assertEqual(list(csv.reader(fh)),expected)

    def test_literal_placeholder_and_session_binding(self):
        a = self.file("sample.md","Example [[EMAIL_01]]\nqa-alpha@example.invalid\n")
        b = self.file("second.md","qa-other@example.invalid\n")
        self.redact(a,"first")
        self.redact(b,"second")
        safe = self.root/"first"/"sample.redacted.md"
        self.cli("restore",safe,"--out-dir",self.root/"wrong","--vault",self.root/"second.json",expect=2)
        self.assertFalse((self.root/"wrong").exists())
        self.cli("restore",safe,"--out-dir",self.root/"right","--vault",self.root/"first.json")
        self.assertEqual(a.read_bytes(),(self.root/"right"/"sample.restored.md").read_bytes())
        self.cli("redact",b,"--out-dir",self.root/"reused","--vault",self.root/"first.json",expect=2)
        self.cli("redact",b,"--out-dir",self.root/"new","--vault",self.root/"new.json","--reuse-vault",self.root/"first.json")
        self.assertEqual(json.loads((self.root/"new.json").read_text())["namespace"],json.loads((self.root/"first.json").read_text())["namespace"])

    def test_duplicate_names_all_outputs_and_original_protected(self):
        a = self.file("a/notes.txt","one")
        b = self.file("b/notes.txt","two")
        self.cli("redact",a,b,"--out-dir",self.root/"collision","--vault",self.root/"v.json",expect=2)
        self.cli("redact",a,"--out-dir",self.root/"vault-is-input","--vault",a,expect=2)
        self.cli("redact",a,"--out-dir",self.root/"report-is-input","--vault",self.root/"v.json","--report",b,"--json-out",a,expect=2,report=False)
        self.assertEqual(a.read_text(),"one")
        self.assertEqual(b.read_text(),"two")
        self.assertFalse((self.root/"collision").exists())
        self.assertFalse((self.root/"v.json").exists())

    def test_existing_destination_and_hardlink_are_refused(self):
        a = self.file("orig.txt","original")
        prior = self.file("out/orig.redacted.txt","keep")
        self.cli("redact",a,"--out-dir",prior.parent,"--vault",self.root/"v.json",expect=2)
        self.assertEqual(prior.read_text(),"keep")
        alias = self.root/"alias.txt"
        os.link(a,alias)
        self.cli("redact",a,alias,"--out-dir",self.root/"new","--vault",self.root/"v.json",expect=2)
        self.assertEqual(a.read_text(),"original")

    def test_directory_symlink_is_refused_but_trusted_physical_path_works(self):
        physical = self.root / "physical"
        physical.mkdir()
        alias = self.root / "alias-dir"
        try:
            alias.symlink_to(physical, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Host does not permit creating directory symlinks")
        doc = self.file("physical/original.txt", "safe synthetic contact qa@example.invalid")
        before = doc.read_bytes()
        self.cli("redact", alias / "original.txt", "--out-dir", self.root/"bad",
                 "--vault", self.root/"bad.json", expect=2)
        self.cli("redact", doc, "--out-dir", alias/"share",
                 "--vault", self.root/"bad2.json", expect=2)
        self.assertFalse((physical/"share").exists())
        self.assertFalse((self.root/"bad.json").exists())
        self.assertFalse((self.root/"bad2.json").exists())
        self.assertEqual(doc.read_bytes(), before)
        self.redact(doc.resolve(), "approved")
        self.assertTrue((self.root/"approved"/"original.redacted.txt").is_file())

    def test_file_symlink_is_not_treated_as_an_independent_input(self):
        source = self.file("original.txt", "original synthetic")
        alias = self.root/"shortcut.txt"
        try:
            alias.symlink_to(source)
        except (OSError, NotImplementedError):
            self.skipTest("Host does not permit creating file symlinks")
        self.cli("redact", alias, "--out-dir", self.root/"bad-file",
                 "--vault", self.root/"bad-file.json", expect=2)
        self.assertEqual(source.read_text(), "original synthetic")
        self.assertFalse((self.root/"bad-file").exists())
        self.assertFalse((self.root/"bad-file.json").exists())

    def test_run_formatting_untouched_text_roundtrip(self):
        base = self.fixture("docx")
        p = self.root/"format.docx"
        self.replace_part(base,p,{"word/document.xml": f'<w:document xmlns:w="{W[1:-1]}"><w:body><w:p><w:r><w:t>Contact: </w:t></w:r><w:r><w:t>qa-format@</w:t></w:r><w:r><w:t>example.invalid</w:t></w:r><w:r><w:rPr><w:b/></w:rPr><w:t> Important deadline</w:t></w:r></w:p></w:body></w:document>'})
        self.redact(p,"word-ok")
        red = self.root/"word-ok"/"format.redacted.docx"
        self.cli("restore",red,"--out-dir",self.root/"format-rest","--vault",self.root/"word-ok.json")
        for f in [red,self.root/"format-rest"/"format.restored.docx"]:
            with zipfile.ZipFile(f) as z:
                runs=list(ET.fromstring(z.read("word/document.xml")).iter(W+"r"))
            self.assertEqual(runs[-1].find(W+"t").text," Important deadline")
            self.assertIsNotNone(runs[-1].find(W+"rPr/"+W+"b"))

    def test_report_is_ordinal_and_values_not_exposed(self):
        path=self.file("qa-person@example.invalid.txt","password: synthetic-long-password\n")
        result=self.redact(path,"private",2)
        raw=json.dumps(result)
        self.assertNotIn("qa-person",raw)
        self.assertNotIn("synthetic-long-password",raw)
        self.assertEqual(result["files"][0]["input"],"file-001")


if __name__ == "__main__":
    unittest.main()
