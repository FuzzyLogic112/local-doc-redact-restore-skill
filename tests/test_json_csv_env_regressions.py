#!/usr/bin/env python3
"""Regression tests for JSON field redaction/audit, CSV audit parity, boundary-safe names, secrets_only, and .env files."""

from __future__ import annotations

import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_SCRIPTS = REPO_ROOT / "skills" / "local-doc-redact-restore" / "scripts"
ENGINE_PY = SKILL_SCRIPTS / "redact_restore.py"

sys.path.insert(0, str(SKILL_SCRIPTS))
import redact_restore as eng  # noqa: E402


class TestJsonCsvBoundaryDotenvRegressions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ldrr-reg-")
        self.root = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_json_sensitive_fields_redacted_audited_and_restored(self) -> None:
        raw_payload = {
            "service": "Annual Billing Gateway",
            "max_tokens": 4096,
            "database": {
                "host": "127.0.0.1",
                "port": 5432,
                "password": " short\"Pass\\2026! ",
            },
            "auth": {
                "apiKey": "synthKey99",
                "client_secret": "top secret phrase",
                "webhookToken": "wh_tok_7788",
            },
            "contact": {
                "name": "Ann",
                "email": "ann.mercer@example.test",
                "summary": "Ann reviewed the Annual Billing Gateway budget.",
            },
        }
        json_file = self.root / "service_config.json"
        json_file.write_text(json.dumps(raw_payload, ensure_ascii=False, indent=2), encoding="utf-8")

        # 1. Independent audit on raw JSON must FAIL and catch password/secrets/name
        raw_audit = eng.execute_audit_files([json_file], mode="pii")
        self.assertEqual(raw_audit["verdict"], "FAIL", raw_audit)
        self.assertEqual(raw_audit["files"][0]["reason_code"], "RESIDUAL_PII_DETECTED")
        detected_cats = {item["category"] for item in raw_audit["files"][0]["residual_audit"]["residual_detected"]}
        self.assertIn("SECRET", detected_cats)
        self.assertIn("PERSON", detected_cats)

        # 2. Redact JSON in pii mode -> PASS, valid JSON output, zero raw secrets, unrelated text intact
        out_dir = self.root / "json-out"
        vault_path = self.root / "vaults" / "json.vault.json"
        report_md = self.root / "reports" / "json-redact.md"
        report_json = self.root / "reports" / "json-redact.json"
        proc = subprocess.run(
            [
                sys.executable,
                str(ENGINE_PY),
                "redact",
                str(json_file),
                "--out-dir",
                str(out_dir),
                "--vault",
                str(vault_path),
                "--report",
                str(report_md),
                "--json-out",
                str(report_json),
            ],
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))

        redacted_file = out_dir / "service_config.redacted.json"
        self.assertTrue(redacted_file.is_file())
        redacted_obj = json.loads(redacted_file.read_text(encoding="utf-8"))

        # Sensitive fields must be redacted to placeholders
        self.assertNotIn("short\"Pass\\2026!", json.dumps(redacted_obj))
        self.assertNotIn("synthKey99", json.dumps(redacted_obj))
        self.assertNotIn("top secret phrase", json.dumps(redacted_obj))
        self.assertNotIn("wh_tok_7788", json.dumps(redacted_obj))
        self.assertNotEqual(redacted_obj["contact"]["name"], "Ann")
        self.assertNotIn("ann.mercer@example.test", json.dumps(redacted_obj))

        # Unrelated text ("Annual", max_tokens, port, loopback IP) must stay untouched
        self.assertEqual(redacted_obj["service"], "Annual Billing Gateway")
        self.assertEqual(redacted_obj["max_tokens"], 4096)
        self.assertEqual(redacted_obj["database"]["port"], 5432)
        self.assertEqual(redacted_obj["database"]["host"], "127.0.0.1")
        self.assertIn("Annual Billing Gateway budget.", redacted_obj["contact"]["summary"])
        self.assertNotIn("Ann reviewed", redacted_obj["contact"]["summary"])

        # Reports must not leak raw sensitive values
        for rep_text in (report_md.read_text(encoding="utf-8"), report_json.read_text(encoding="utf-8")):
            for secret in ("Pass", "synthKey99", "top secret phrase", "wh_tok_7788", "ann.mercer"):
                self.assertNotIn(secret, rep_text)

        # 3. Independent audit on redacted JSON (without vault and with vault) must PASS
        self.assertEqual(eng.execute_audit_files([redacted_file], mode="pii")["verdict"], "PASS")
        self.assertEqual(eng.execute_audit_files([redacted_file], vault_path=vault_path, mode="pii")["verdict"], "PASS")

        # 4. If a password remains unredacted in a JSON file, independent audit must FAIL
        leaked_json = self.root / "leaked.json"
        leaked_obj = json.loads(redacted_file.read_text(encoding="utf-8"))
        leaked_obj["database"]["password"] = "tiny"
        leaked_json.write_text(json.dumps(leaked_obj), encoding="utf-8")
        leaked_audit = eng.execute_audit_files([leaked_json], mode="pii")
        self.assertEqual(leaked_audit["verdict"], "FAIL")

        # 5. Restore round-trip recovers exact JSON values including quotes and backslashes
        rest_dir = self.root / "json-restored"
        rest_res = eng.execute_restore_batch([redacted_file], rest_dir, vault_path)
        self.assertEqual(rest_res["verdict"], "PASS")
        restored_obj = json.loads((rest_dir / "service_config.restored.json").read_text(encoding="utf-8"))
        self.assertEqual(restored_obj, raw_payload)

    def test_invalid_json_explicitly_reported_in_redact_and_audit(self) -> None:
        broken_json = self.root / "broken.json"
        broken_json.write_text('{"password": "secret", "trailing": }', encoding="utf-8")

        red_report = self.root / "broken-redact.json"
        p_red = subprocess.run(
            [
                sys.executable,
                str(ENGINE_PY),
                "redact",
                str(broken_json),
                "--out-dir",
                str(self.root / "broken-out"),
                "--vault",
                str(self.root / "broken.vault.json"),
                "--json-out",
                str(red_report),
            ],
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(p_red.returncode, 2)
        self.assertFalse((self.root / "broken-out").exists())
        red_data = json.loads(red_report.read_text(encoding="utf-8"))
        self.assertEqual(red_data["verdict"], "UNVERIFIED")
        self.assertEqual(red_data["files"][0]["reason_code"], "JSON_PARSE_ERROR")
        self.assertNotIn("secret", json.dumps(red_data))

        aud_report = self.root / "broken-audit.json"
        p_aud = subprocess.run(
            [
                sys.executable,
                str(ENGINE_PY),
                "audit",
                str(broken_json),
                "--json-out",
                str(aud_report),
            ],
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(p_aud.returncode, 2)
        aud_data = json.loads(aud_report.read_text(encoding="utf-8"))
        self.assertEqual(aud_data["verdict"], "UNVERIFIED")
        self.assertEqual(aud_data["files"][0]["reason_code"], "JSON_PARSE_ERROR")

        # Also verify restore reports JSON_PARSE_ERROR cleanly when handed malformed JSON
        valid_src = self.root / "valid.json"
        valid_src.write_text('{"password": "initSecretValue"}', encoding="utf-8")
        eng.execute_redact_batch([valid_src], self.root / "v-out", self.root / "v.vault.json")
        rest_report = self.root / "broken-restore.json"
        p_res = subprocess.run(
            [
                sys.executable,
                str(ENGINE_PY),
                "restore",
                str(broken_json),
                "--out-dir",
                str(self.root / "broken-rest-out"),
                "--vault",
                str(self.root / "v.vault.json"),
                "--json-out",
                str(rest_report),
            ],
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(p_res.returncode, 2)
        rest_data = json.loads(rest_report.read_text(encoding="utf-8"))
        self.assertEqual(rest_data["verdict"], "UNVERIFIED")
        self.assertEqual(rest_data["files"][0]["reason_code"], "JSON_PARSE_ERROR")

    def test_csv_independent_audit_catches_name_column_without_creating_vault(self) -> None:
        csv_file = self.root / "roster.csv"
        with csv_file.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["姓名", "name", "部门", "备注"])
            writer.writerow(["林清河", "Ann", "财务部", "Annual budget owner"])

        files_before = set(self.root.rglob("*"))
        aud_json = self.root / "csv-audit.json"
        proc = subprocess.run(
            [
                sys.executable,
                str(ENGINE_PY),
                "audit",
                str(csv_file),
                "--json-out",
                str(aud_json),
            ],
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 1)
        aud_data = json.loads(aud_json.read_text(encoding="utf-8"))
        self.assertEqual(aud_data["verdict"], "FAIL")
        self.assertEqual(aud_data["files"][0]["reason_code"], "RESIDUAL_PII_DETECTED")
        cats = [x["category"] for x in aud_data["files"][0]["residual_audit"]["residual_detected"]]
        self.assertIn("PERSON", cats)
        # Ensure independent audit only created the requested report file (no vault / restore mapping)
        files_after = set(self.root.rglob("*"))
        self.assertEqual(files_after - files_before, {aud_json})

        # After redacting the CSV, independent audit (without vault) passes AND "Annual" is preserved
        out_dir = self.root / "csv-redacted"
        vault_path = self.root / "csv.vault.json"
        red_res = eng.execute_redact_batch([csv_file], out_dir, vault_path, mode="pii")
        self.assertEqual(red_res["verdict"], "PASS", red_res)
        red_csv = out_dir / "roster.redacted.csv"
        rows = list(csv.reader(red_csv.read_text(encoding="utf-8").splitlines()))
        self.assertEqual(rows[1][3], "Annual budget owner")
        self.assertNotEqual(rows[1][0], "林清河")
        self.assertNotEqual(rows[1][1], "Ann")

        clean_audit = eng.execute_audit_files([red_csv], mode="pii")
        self.assertEqual(clean_audit["verdict"], "PASS", clean_audit)

    def test_short_name_boundary_and_secrets_only_preserves_pii(self) -> None:
        csv_file = self.root / "team.csv"
        csv_file.write_text(
            "name,email,api_key,notes\n"
            "Ann,ann@example.test,synth_secret_98765,Ann leads Annual & Biannually Announcement reviews for MaryAnn\n",
            encoding="utf-8",
        )
        json_file = self.root / "team.json"
        json_file.write_text(
            json.dumps(
                {
                    "name": "Ann",
                    "phone": "13800138001",
                    "password": "myJsonPassword!",
                    "memo": "Prepared by: Ann Mercer for Annual Plan",
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )

        # 1. In pii mode: standalone "Ann" is redacted, but "Annual", "Biannually", "Announcement", "MaryAnn" stay intact
        pii_out = self.root / "pii-out"
        pii_vault = self.root / "pii.vault.json"
        pii_res = eng.execute_redact_batch([csv_file, json_file], pii_out, pii_vault, mode="pii")
        self.assertEqual(pii_res["verdict"], "PASS", pii_res)
        pii_csv_text = (pii_out / "team.redacted.csv").read_text(encoding="utf-8")
        self.assertIn("Annual & Biannually Announcement reviews for MaryAnn", pii_csv_text)
        self.assertNotIn("Ann leads", pii_csv_text)

        # 2. In secrets_only mode: secrets are redacted, while names/emails/phones remain untouched!
        sec_out = self.root / "sec-out"
        sec_vault = self.root / "sec.vault.json"
        sec_res = eng.execute_redact_batch([csv_file, json_file], sec_out, sec_vault, mode="secrets_only")
        self.assertEqual(sec_res["verdict"], "PASS", sec_res)

        sec_csv_rows = list(csv.reader((sec_out / "team.redacted.csv").read_text(encoding="utf-8").splitlines()))
        self.assertEqual(sec_csv_rows[1][0], "Ann")
        self.assertEqual(sec_csv_rows[1][1], "ann@example.test")
        self.assertNotEqual(sec_csv_rows[1][2], "synth_secret_98765")

        sec_json_obj = json.loads((sec_out / "team.redacted.json").read_text(encoding="utf-8"))
        self.assertEqual(sec_json_obj["name"], "Ann")
        self.assertEqual(sec_json_obj["phone"], "13800138001")
        self.assertIn("Ann Mercer", sec_json_obj["memo"])
        self.assertNotEqual(sec_json_obj["password"], "myJsonPassword!")

        # Independent audit in secrets_only mode must PASS on secrets-redacted outputs and FAIL on raw
        self.assertEqual(
            eng.execute_audit_files(
                [sec_out / "team.redacted.csv", sec_out / "team.redacted.json"],
                mode="secrets_only",
            )["verdict"],
            "PASS",
        )
        self.assertEqual(eng.execute_audit_files([json_file], mode="secrets_only")["verdict"], "FAIL")

    def test_exact_dotenv_filename_redact_audit_and_restore(self) -> None:
        dotenv_file = self.root / ".env"
        dotenv_content = (
            "# Synthetic environment config\n"
            "APP_TITLE=AnnualBudgetPortal\n"
            "OWNER_NAME=Ann\n"
            "OWNER_EMAIL=ann@example.test\n"
            "DB_PASSWORD=short1!\n"
            'JWT_SECRET="my-dotenv-jwt-secret"\n'
            "OPENAI_API_KEY=sk-proj-syntheticTESTkey0123456789ABCDEF\n"
        )
        dotenv_file.write_text(dotenv_content, encoding="utf-8")

        # Raw .env must FAIL independent audit (NOT UNVERIFIED/UNSUPPORTED_EXTENSION!)
        raw_aud = eng.execute_audit_files([dotenv_file], mode="pii")
        self.assertEqual(raw_aud["verdict"], "FAIL", raw_aud)

        # Redact .env
        out_dir = self.root / "dotenv-out"
        vault_path = self.root / "dotenv.vault.json"
        red_res = eng.execute_redact_batch([dotenv_file], out_dir, vault_path, mode="pii")
        self.assertEqual(red_res["verdict"], "PASS", red_res)

        redacted_env = Path(red_res["files"][0]["output"])
        self.assertTrue(redacted_env.is_file())
        red_text = redacted_env.read_text(encoding="utf-8")
        self.assertIn("APP_TITLE=AnnualBudgetPortal", red_text)
        self.assertNotIn("short1!", red_text)
        self.assertNotIn("my-dotenv-jwt-secret", red_text)
        self.assertNotIn("sk-proj-syntheticTESTkey0123456789ABCDEF", red_text)
        self.assertNotIn("OWNER_NAME=Ann\n", red_text)
        self.assertNotIn("ann@example.test", red_text)

        # Independent audit on redacted .env must PASS
        self.assertEqual(eng.execute_audit_files([redacted_env], mode="pii")["verdict"], "PASS")
        self.assertEqual(eng.execute_audit_files([redacted_env], vault_path=vault_path, mode="pii")["verdict"], "PASS")

        # Restore round-trip must reproduce exact original .env content
        rest_dir = self.root / "dotenv-restored"
        rest_res = eng.execute_restore_batch([redacted_env], rest_dir, vault_path)
        self.assertEqual(rest_res["verdict"], "PASS", rest_res)
        restored_env = Path(rest_res["files"][0]["output"])
        self.assertEqual(restored_env.read_text(encoding="utf-8"), dotenv_content)

        # In secrets_only mode, .env secrets are redacted while OWNER_NAME / OWNER_EMAIL stay intact
        sec_env_out = self.root / "dotenv-sec-out"
        sec_env_vault = self.root / "dotenv-sec.vault.json"
        sec_env_res = eng.execute_redact_batch([dotenv_file], sec_env_out, sec_env_vault, mode="secrets_only")
        self.assertEqual(sec_env_res["verdict"], "PASS", sec_env_res)
        sec_env_text = Path(sec_env_res["files"][0]["output"]).read_text(encoding="utf-8")
        self.assertIn("OWNER_NAME=Ann\n", sec_env_text)
        self.assertIn("OWNER_EMAIL=ann@example.test\n", sec_env_text)
        self.assertNotIn("short1!", sec_env_text)
        self.assertNotIn("my-dotenv-jwt-secret", sec_env_text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
