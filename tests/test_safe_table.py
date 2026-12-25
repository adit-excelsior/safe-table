import io
import json
import os
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from decimal import Decimal, ROUND_HALF_EVEN
from pathlib import Path

import safe_table
from safe_table import (
    MaskConfig,
    MaskingEngine,
    cli,
    load_table,
    load_tables,
    read_xlsx_sheets,
    save_tables,
    write_xlsx_sheets,
    render_html_report,
    render_markdown_report,
    scan_table,
    unmask_rows,
    CSVIntegrityError,
    DEFAULT_ROUNDING,
    format_numeric,
    parse_numeric,
    verify_no_leaks,
)
from safe_table.detector import EMAIL_RE
from safe_table.io_utils import TableData, save_table
from safe_table.matcher import EntityEntry, EntityMatcher
from safe_table.report import render_json_report


class TestSafeTable(unittest.TestCase):
    def setUp(self):
        self.examples_dir = Path(__file__).resolve().parent.parent / "examples"
        self.customers = load_table(self.examples_dir / "customers.csv")
        self.orders = load_table(self.examples_dir / "orders.csv")
        self.tickets = load_table(self.examples_dir / "support_tickets.csv")

    def test_scan_detects_pii_and_free_text(self):
        c_scan = scan_table(self.customers, explicit_keys=["customer_id"])
        cats = {f.column: f.category for f in c_scan.findings}
        self.assertEqual(cats["customer_id"], "key")
        self.assertEqual(cats["email"], "email")
        self.assertEqual(cats["phone"], "phone")
        self.assertEqual(cats["ip_address"], "ip_address")
        self.assertEqual(cats["full_name"], "person_name")
        self.assertEqual(cats["company"], "company")
        self.assertEqual(cats["annual_revenue"], "amount")

        t_scan = scan_table(self.tickets, explicit_keys=["customer_id"])
        t_cats = {f.column: f.category for f in t_scan.findings}
        self.assertEqual(t_cats["agent_notes"], "free_text")

    def test_multi_table_join_integrity_and_zero_leaks(self):
        cfg = MaskConfig(
            salt="unit-test-fixed-salt-001",
            keys=["customer_id"],
            jitter={"annual_revenue": 0.05, "amount_usd": 0.05},
            shift_dates_days=14,
        )
        engine = MaskingEngine(cfg)
        result = engine.process_tables([self.customers, self.orders, self.tickets])

        # Leak check must pass with 0 leaks
        self.assertTrue(result.leak_check.passed, msg=str(result.leak_check.leaks_found))
        self.assertGreater(result.leak_check.checked_values, 15)

        # Join integrity must be 100% preserved across all 3 tables
        self.assertEqual(len(result.join_checks), 1)
        jc = result.join_checks[0]
        self.assertTrue(jc.preserved)
        self.assertEqual(jc.source_distinct_union, jc.masked_distinct_union)
        self.assertEqual(jc.source_intersection, jc.masked_intersection)

        # Verify actual SQL-like join row count matches identically before vs after
        m_cust, m_ord, m_tkt = result.masked_tables
        src_join_count = sum(
            1 for o in self.orders.rows if any(c["customer_id"] == o["customer_id"] for c in self.customers.rows)
        )
        msk_join_count = sum(
            1 for o in m_ord.rows if any(c["customer_id"] == o["customer_id"] for c in m_cust.rows)
        )
        self.assertEqual(src_join_count, msk_join_count)

        # Verify free-text inline scrubbing removed real name, email, phone, IP, and CUST-1001
        note0 = m_tkt.rows[0]["agent_notes"]
        self.assertNotIn("Ananya Sharma", note0)
        self.assertNotIn("ananya.sharma@northwind-demo.example", note0)
        self.assertNotIn("203.0.113.10", note0)
        self.assertNotIn("CUST-1001", note0)
        # And replaced CUST-1001, email, phone, and IP inside agent_notes with the EXACT same pseudonyms!
        masked_c1 = m_cust.rows[0]["customer_id"]
        self.assertIn(masked_c1, note0)
        self.assertIn(m_cust.rows[0]["email"], note0)
        self.assertIn(m_cust.rows[0]["phone"], note0)
        self.assertIn(m_cust.rows[0]["ip_address"], note0)

    def test_jitter_bounds_and_determinism(self):
        cfg = MaskConfig(
            salt="deterministic-salt-42",
            keys=["customer_id"],
            jitter={"amount_usd": 0.05},
        )
        res1 = MaskingEngine(cfg).process_tables([self.orders])
        res2 = MaskingEngine(cfg).process_tables([self.orders])
        self.assertEqual(res1.masked_tables[0].rows, res2.masked_tables[0].rows)
        self.assertEqual(len(res1.jitter_summaries), 1)
        self.assertLessEqual(res1.jitter_summaries[0].max_row_delta_pct, 5.01)

    def test_date_shift_preserves_inter_event_interval(self):
        cfg = MaskConfig(
            salt="date-shift-salt",
            keys=["customer_id"],
            shift_dates_days=20,
        )
        res = MaskingEngine(cfg).process_tables([self.customers, self.orders])
        m_cust, m_ord = res.masked_tables

        # CUST-1001 signed up 2025-01-12 and placed ORD-5001 on 2025-01-20 (8-day delta)
        orig_delta = (
            datetime.strptime(self.orders.rows[0]["order_date"], "%Y-%m-%d")
            - datetime.strptime(self.customers.rows[0]["signup_date"], "%Y-%m-%d")
        ).days
        masked_delta = (
            datetime.strptime(m_ord.rows[0]["order_date"], "%Y-%m-%d")
            - datetime.strptime(m_cust.rows[0]["signup_date"], "%Y-%m-%d")
        ).days
        self.assertEqual(orig_delta, masked_delta)
        self.assertNotEqual(self.customers.rows[0]["signup_date"], m_cust.rows[0]["signup_date"])

    def test_unmask_roundtrip_restores_original_entities(self):
        cfg = MaskConfig(salt="vault-test-salt", keys=["customer_id"])
        res = MaskingEngine(cfg).process_tables([self.customers, self.orders])
        m_cust = res.masked_tables[0]

        # Simulate an AI-generated summary table containing masked customer_ids and names
        ai_summary = TableData(
            name="ai_churn_risk.csv",
            path=Path("ai_churn_risk.csv"),
            fmt="csv",
            columns=["customer_id", "full_name", "recommendation"],
            rows=[
                {
                    "customer_id": m_cust.rows[0]["customer_id"],
                    "full_name": m_cust.rows[0]["full_name"],
                    "recommendation": f"Prioritize outreach for {m_cust.rows[0]['customer_id']}",
                }
            ],
        )
        restored, count = unmask_rows(ai_summary, res.vault)
        self.assertGreaterEqual(count, 3)
        self.assertEqual(restored.rows[0]["customer_id"], "CUST-1001")
        self.assertEqual(restored.rows[0]["full_name"], "Ananya Sharma")
        self.assertIn("CUST-1001", restored.rows[0]["recommendation"])

    def test_json_and_jsonl_formats_and_token_style(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "users.jsonl"
            records = [
                {"user_id": "U-10", "email": "alice@test-org.example", "full_name": "Alice Wong"},
                {"user_id": "U-11", "email": "bob@test-org.example", "full_name": "Bob Singh"},
            ]
            p.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
            tbl = load_table(p)
            res = MaskingEngine(MaskConfig(salt="s1", keys=["user_id"], style="token")).process_tables([tbl])
            out_p = Path(tmp) / "out.jsonl"
            save_table(res.masked_tables[0], out_p)
            reloaded = load_table(out_p)
            self.assertEqual(len(reloaded.rows), 2)
            self.assertTrue(reloaded.rows[0]["full_name"].startswith("PERSON_"))
            self.assertTrue(reloaded.rows[0]["email"].endswith("@example.invalid"))

    def test_reports_and_cli_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "masked"
            vault_p = tmp_path / "vault.json"
            html_p = tmp_path / "audit.html"
            md_p = tmp_path / "audit.md"

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(
                    [
                        "mask",
                        str(self.examples_dir / "customers.csv"),
                        str(self.examples_dir / "orders.csv"),
                        str(self.examples_dir / "support_tickets.csv"),
                        "--keys", "customer_id",
                        "--jitter-amounts", "0.05",
                        "--shift-dates", "10",
                        "--salt", "cli-test-salt",
                        "--out", str(out_dir),
                        "--vault", str(vault_p),
                        "--report", str(html_p),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue((out_dir / "customers.csv").exists())
            self.assertTrue(vault_p.exists())
            html_content = html_p.read_text(encoding="utf-8")
            self.assertIn("safe-table Pseudonymization Audit Report", html_content)
            self.assertIn("PASS", html_content)

            # Verify subcommand passes cleanly
            vbuf = io.StringIO()
            with redirect_stdout(vbuf):
                vrc = cli.main([
                    "verify",
                    "--source",
                    str(self.examples_dir / "customers.csv"),
                    str(self.examples_dir / "orders.csv"),
                    str(self.examples_dir / "support_tickets.csv"),
                    "--masked", str(out_dir),
                    "--keys", "customer_id",
                ])
            self.assertEqual(vrc, 0)
            self.assertIn("PASS:", vbuf.getvalue())

            # Unmask subcommand restores customers.csv
            restored_p = tmp_path / "restored_customers.csv"
            ubuf = io.StringIO()
            with redirect_stdout(ubuf):
                urc = cli.main(
                    [
                        "unmask",
                        str(out_dir / "customers.csv"),
                        "--vault", str(vault_p),
                        "--out", str(restored_p),
                    ]
                )
            self.assertEqual(urc, 0)
            restored_tbl = load_table(restored_p)
            self.assertEqual(restored_tbl.rows[0]["customer_id"], "CUST-1001")
            self.assertEqual(restored_tbl.rows[0]["full_name"], "Ananya Sharma")

            # Scan subcommand JSON output
            sbuf = io.StringIO()
            with redirect_stdout(sbuf):
                src = cli.main(["scan", str(self.examples_dir), "--format", "json"])
            self.assertEqual(src, 0)
            sdata = json.loads(sbuf.getvalue())
            self.assertIn("customer_id", sdata["inferred_shared_keys"])

            # Verify markdown report renderer
            res = MaskingEngine(MaskConfig(salt="md", keys=["customer_id"])).process_tables([self.customers, self.orders])
            md_text = render_markdown_report(res)
            self.assertIn("## Cross-Table Join Integrity", md_text)
            html_text = render_html_report(res)
            self.assertIn("Cross-Table Join Integrity", html_text)

    def test_verify_catches_simulated_leak(self):
        # Deliberately pass unmasked source as "masked" to confirm verify_no_leaks fails
        leak_res = verify_no_leaks([self.customers], [self.customers])
        self.assertFalse(leak_res.passed)
        self.assertGreater(len(leak_res.leaks_found), 0)



    def test_example_datasets_scale_and_policy_config(self):
        self.assertGreaterEqual(len(self.customers.rows), 50)
        self.assertGreaterEqual(len(self.orders.rows), 50)
        self.assertGreaterEqual(len(self.tickets.rows), 50)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "masked"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(
                    [
                        "mask",
                        str(self.examples_dir),
                        "--config", str(self.examples_dir / "policy.json"),
                        "--salt", "policy-test-salt",
                        "--out", str(out_dir),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("PASS (0 verbatim residual matches", buf.getvalue())
            # Ensure policy.json was skipped as a table input and all 3 CSVs were masked
            self.assertTrue((out_dir / "customers.csv").exists())
            self.assertTrue((out_dir / "orders.csv").exists())
            self.assertTrue((out_dir / "support_tickets.csv").exists())
            self.assertFalse((out_dir / "policy.json").exists())

    def test_walkthrough_notebook_valid_nbformat(self):
        nb_path = self.examples_dir / "walkthrough.ipynb"
        nb = json.loads(nb_path.read_text(encoding="utf-8"))
        self.assertEqual(nb.get("nbformat"), 4)
        code_cells = [c for c in nb.get("cells", []) if c.get("cell_type") == "code"]
        self.assertGreaterEqual(len(code_cells), 6)
        self.assertTrue(all(c.get("outputs") for c in code_cells))



    def test_xlsx_read_multisheet_example_and_dates(self):
        xlsx_path = self.examples_dir / "crm_export.xlsx"
        tables = load_tables(xlsx_path)
        self.assertEqual([t.sheet_name for t in tables], ["Customers", "Orders", "SupportTickets"])
        self.assertEqual(len(tables[0].rows), 55)
        self.assertEqual(len(tables[1].rows), 85)
        self.assertEqual(len(tables[2].rows), 55)
        self.assertEqual(tables[0].rows[0]["signup_date"], "2025-01-12")
        self.assertEqual(tables[1].rows[0]["order_date"], "2025-01-20")
        self.assertEqual(tables[0].rows[0]["customer_id"], "CUST-1001")

    def test_xlsx_multisheet_mask_verify_and_unmask_cli(self):
        xlsx_path = self.examples_dir / "crm_export.xlsx"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "masked_xlsx"
            vault_p = tmp_path / "xlsx_vault.json"
            rep_p = tmp_path / "xlsx_audit.html"
            restored_p = tmp_path / "restored.xlsx"

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(
                    [
                        "mask",
                        str(xlsx_path),
                        "--keys", "customer_id",
                        "--jitter-amounts", "0.05",
                        "--shift-dates", "14",
                        "--salt", "xlsx-e2e-salt",
                        "--out", str(out_dir),
                        "--vault", str(vault_p),
                        "--report", str(rep_p),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("[PRESERVED]", buf.getvalue())
            self.assertIn("PASS (0 verbatim residual matches", buf.getvalue())

            masked_xlsx = out_dir / "crm_export.xlsx"
            self.assertTrue(masked_xlsx.exists())
            masked_tables = load_tables(masked_xlsx)
            self.assertEqual([t.sheet_name for t in masked_tables], ["Customers", "Orders", "SupportTickets"])
            self.assertEqual(len(masked_tables[0].rows), 55)
            self.assertEqual(len(masked_tables[1].rows), 85)
            self.assertEqual(len(masked_tables[2].rows), 55)

            m_cust0 = masked_tables[0].rows[0]
            m_ord0 = masked_tables[1].rows[0]
            m_tkt0 = masked_tables[2].rows[0]
            self.assertEqual(m_cust0["customer_id"], m_ord0["customer_id"])
            self.assertEqual(m_cust0["customer_id"], m_tkt0["customer_id"])
            self.assertIn(m_cust0["customer_id"], m_tkt0["agent_notes"])
            self.assertIn(m_cust0["email"], m_tkt0["agent_notes"])
            self.assertNotIn("Ananya Sharma", m_tkt0["agent_notes"])

            delta = (
                datetime.strptime(m_ord0["order_date"], "%Y-%m-%d")
                - datetime.strptime(m_cust0["signup_date"], "%Y-%m-%d")
            ).days
            self.assertEqual(delta, 8)

            vbuf = io.StringIO()
            with redirect_stdout(vbuf):
                vrc = cli.main(["verify", "--source", str(xlsx_path), "--masked", str(masked_xlsx)])
            self.assertEqual(vrc, 0)
            self.assertIn("PASS:", vbuf.getvalue())

            ubuf = io.StringIO()
            with redirect_stdout(ubuf):
                urc = cli.main(
                    [
                        "unmask",
                        str(masked_xlsx),
                        "--vault", str(vault_p),
                        "--out", str(restored_p),
                    ]
                )
            self.assertEqual(urc, 0)
            restored_tables = load_tables(restored_p)
            self.assertEqual([t.sheet_name for t in restored_tables], ["Customers", "Orders", "SupportTickets"])
            self.assertEqual(restored_tables[0].rows[0]["customer_id"], "CUST-1001")
            self.assertEqual(restored_tables[0].rows[0]["full_name"], "Ananya Sharma")
            self.assertEqual(restored_tables[1].rows[0]["customer_id"], "CUST-1001")
            self.assertIn("Ananya Sharma", restored_tables[2].rows[0]["agent_notes"])

    def test_xlsx_sheets_filter_and_mixed_csv_join(self):
        xlsx_path = self.examples_dir / "crm_export.xlsx"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "mixed_out"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(
                    [
                        "mask",
                        str(xlsx_path),
                        str(self.examples_dir / "orders.csv"),
                        "--sheets", "Customers",
                        "--keys", "customer_id",
                        "--salt", "mixed-salt-99",
                        "--out", str(out_dir),
                    ]
                )
            self.assertEqual(rc, 0)
            m_xlsx_sheets = load_tables(out_dir / "crm_export.xlsx")
            self.assertEqual([t.sheet_name for t in m_xlsx_sheets], ["Customers"])
            m_csv_orders = load_table(out_dir / "orders.csv")
            self.assertEqual(
                m_xlsx_sheets[0].rows[0]["customer_id"],
                m_csv_orders.rows[0]["customer_id"],
            )

    def test_xlsx_edge_cases_sparse_xml_chars_and_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            wb_path = tmp_path / "edge.xlsx"
            sheets_in = [
                (
                    "Q1 & Q2 / Leads*",
                    ["lead_id", "full_name", "notes", "score"],
                    [
                        {"lead_id": "00123", "full_name": "A & B <Corp>", "notes": "", "score": "98.5"},
                        {"lead_id": "00456", "full_name": "Line\nBreak", "notes": "  spaced  ", "score": "-12"},
                    ],
                )
            ]
            write_xlsx_sheets(wb_path, sheets_in)
            parsed = read_xlsx_sheets(wb_path)
            self.assertEqual(len(parsed), 1)
            s_name, cols, rows = parsed[0]
            self.assertNotIn("/", s_name)
            self.assertNotIn("*", s_name)
            self.assertEqual(cols, ["lead_id", "full_name", "notes", "score"])
            self.assertEqual(rows[0]["lead_id"], "00123")
            self.assertEqual(rows[0]["full_name"], "A & B <Corp>")
            self.assertEqual(rows[0]["notes"], "")
            self.assertEqual(rows[0]["score"], "98.5")
            self.assertEqual(rows[1]["notes"], "  spaced  ")
            self.assertEqual(rows[1]["score"], "-12")



    def test_verify_catches_unmasked_keys_custom_mask_and_freetext(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src_csv = tmp_p / "src.csv"
            msk_csv = tmp_p / "msk.csv"
            raw_content = (
                "customer_id,internal_alias,agent_notes\n"
                "CUST-9001,VIP-Alpha-99,Call user at leak@corp.example or +1-555-019-8888\n"
            )
            src_csv.write_text(raw_content, encoding="utf-8")
            msk_csv.write_text(raw_content, encoding="utf-8")

            err = io.StringIO()
            with redirect_stderr(err):
                rc_key = cli.main(
                    ["verify", "--source", str(src_csv), "--masked", str(msk_csv), "--keys", "customer_id"]
                )
            self.assertEqual(rc_key, 1)
            self.assertIn("FAIL:", err.getvalue())

            err = io.StringIO()
            with redirect_stderr(err):
                rc_mask = cli.main(
                    ["verify", "--source", str(src_csv), "--masked", str(msk_csv), "--mask", "internal_alias"]
                )
            self.assertEqual(rc_mask, 1)
            self.assertIn("FAIL:", err.getvalue())

            err = io.StringIO()
            with redirect_stderr(err):
                rc_ft = cli.main(["verify", "--source", str(src_csv), "--masked", str(msk_csv)])
            self.assertEqual(rc_ft, 1)
            self.assertIn("FAIL:", err.getvalue())

    def test_verify_inconclusive_on_zero_sensitive_values_and_prose_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src_num = tmp_p / "metrics.csv"
            msk_num = tmp_p / "metrics_out.csv"
            src_num.write_text("sku,qty,metric\nSKU-1,10,42.5\n", encoding="utf-8")
            msk_num.write_text("sku,qty,metric\nSKU-1,10,43.1\n", encoding="utf-8")

            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = cli.main(["verify", "--source", str(src_num), "--masked", str(msk_num)])
            self.assertEqual(rc, 2)
            self.assertEqual(out.getvalue(), "")
            self.assertIn("INCONCLUSIVE:", err.getvalue())
            self.assertNotIn("PASS", err.getvalue())

            src_prose = tmp_p / "prose.csv"
            msk_prose = tmp_p / "prose_out.csv"
            src_prose.write_text("ticket_id,agent_notes\nT-1,Called Johnathan Mercer at 742 Evergreen Terrace\n", encoding="utf-8")
            msk_prose.write_text("ticket_id,agent_notes\nT-1,Called Johnathan Mercer at 742 Evergreen Terrace\n", encoding="utf-8")

            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc2 = cli.main(
                    ["verify", "--source", str(src_prose), "--masked", str(msk_prose), "--scrub", "agent_notes"]
                )
            self.assertEqual(rc2, 2)
            self.assertIn("INCONCLUSIVE:", err.getvalue())

    def test_verify_inconclusive_on_missing_masked_table_or_skipped_configured_col(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            out_dir = tmp_p / "masked"
            with redirect_stdout(io.StringIO()):
                rc_m = cli.main(
                    [
                        "mask",
                        str(self.examples_dir / "customers.csv"),
                        str(self.examples_dir / "orders.csv"),
                        str(self.examples_dir / "support_tickets.csv"),
                        "--keys", "customer_id",
                        "--salt", "missing-table-test",
                        "--out", str(out_dir),
                    ]
                )
            self.assertEqual(rc_m, 0)

            err = io.StringIO()
            with redirect_stderr(err):
                rc_v = cli.main(
                    ["verify", "--source", str(self.examples_dir), "--masked", str(out_dir), "--keys", "customer_id"]
                )
            self.assertEqual(rc_v, 1)
            self.assertIn("FAIL:", err.getvalue())
            self.assertIn("Structural failure:", err.getvalue())
            self.assertIn("missing from masked output", err.getvalue())

            err2 = io.StringIO()
            with redirect_stderr(err2):
                rc_v2 = cli.main(
                    [
                        "verify",
                        "--source", str(self.examples_dir / "customers.csv"),
                        "--masked", str(out_dir / "customers.csv"),
                        "--keys", "customer_id",
                        "--mask", "nonexistent_col",
                    ]
                )
            self.assertEqual(rc_v2, 2)
            self.assertIn("was not found in any source table and was skipped", err2.getvalue())

            err3 = io.StringIO()
            with redirect_stderr(err3):
                rc_v3 = cli.main(
                    [
                        "verify",
                        "--source", str(self.examples_dir / "customers.csv"),
                        "--masked", str(out_dir / "customers.csv"),
                        "--keys", "customer_id",
                        "--keep", "customer_id",
                    ]
                )
            self.assertEqual(rc_v3, 2)
            self.assertIn("overridden by keep_columns and was skipped", err3.getvalue())

    def test_mask_exits_0_with_warning_on_inconclusive_never_prints_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src_num = tmp_p / "metrics.csv"
            out_dir = tmp_p / "masked"
            src_num.write_text("sku,qty,metric\nSKU-1,10,100.00\nSKU-2,20,250.00\n", encoding="utf-8")

            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = cli.main(
                    ["mask", str(src_num), "--jitter", "metric:0.05", "--salt", "s", "--out", str(out_dir)]
                )
            self.assertEqual(rc, 0)
            self.assertIn("WARNING: Leak check is INCONCLUSIVE", out.getvalue())
            self.assertNotIn("PASS", out.getvalue())
            self.assertTrue((out_dir / "metrics.csv").exists())
            self.assertIn("No sensitive or free-text columns were classified", err.getvalue())

    def test_verify_catches_short_raw_values_without_false_positives(self):
        src = TableData(
            name="short.csv",
            path=Path("short.csv"),
            fmt="csv",
            columns=["full_name", "note"],
            rows=[{"full_name": "Ali", "note": "Valid row"}],
        )
        leak_res = verify_no_leaks([src], [src])
        self.assertEqual(leak_res.status, "fail")
        self.assertFalse(leak_res.passed)
        self.assertGreaterEqual(len(leak_res.leaks_found), 1)

        masked_res = MaskingEngine(MaskConfig(salt="short-salt")).process_tables([src])
        self.assertEqual(masked_res.leak_check.status, "pass")
        self.assertTrue(masked_res.leak_check.passed)

    def test_verify_pass_message_explains_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            out_dir = tmp_p / "masked"
            with redirect_stdout(io.StringIO()):
                cli.main(
                    [
                        "mask",
                        str(self.examples_dir / "customers.csv"),
                        "--keys", "customer_id",
                        "--salt", "scope-salt",
                        "--out", str(out_dir),
                    ]
                )
            out = io.StringIO()
            with redirect_stdout(out):
                rc = cli.main(
                    [
                        "verify",
                        "--source", str(self.examples_dir / "customers.csv"),
                        "--masked", str(out_dir / "customers.csv"),
                        "--keys", "customer_id",
                    ]
                )
            self.assertEqual(rc, 0)
            txt = out.getvalue()
            self.assertIn("PASS: 0 verbatim residual matches", txt)
            self.assertIn("Inspected structured columns:", txt)
            self.assertIn("does not guarantee zero PII", txt)

    def test_salt_env_var_precedence_and_config_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            out1 = tmp_p / "out1"
            out2 = tmp_p / "out2"
            out3 = tmp_p / "out3"
            out4 = tmp_p / "out4"
            cfg_p = tmp_p / "cfg_with_salt.json"
            cfg_p.write_text(json.dumps({"keys": ["customer_id"], "salt": "cfg-secret"}), encoding="utf-8")

            old_env = os.environ.get("SAFE_TABLE_SALT")
            try:
                os.environ["SAFE_TABLE_SALT"] = "env-secret-123"
                with redirect_stdout(io.StringIO()):
                    cli.main(["mask", str(self.examples_dir / "customers.csv"), "--keys", "customer_id", "--out", str(out1)])
                    cli.main(["mask", str(self.examples_dir / "customers.csv"), "--keys", "customer_id", "--out", str(out2)])
                    cli.main(["mask", str(self.examples_dir / "customers.csv"), "--keys", "customer_id", "--salt", "cli-override", "--out", str(out3)])

                t1 = load_table(out1 / "customers.csv")
                t2 = load_table(out2 / "customers.csv")
                t3 = load_table(out3 / "customers.csv")
                self.assertEqual(t1.rows, t2.rows)
                self.assertNotEqual(t1.rows[0]["customer_id"], t3.rows[0]["customer_id"])

                del os.environ["SAFE_TABLE_SALT"]
                err = io.StringIO()
                with redirect_stdout(io.StringIO()), redirect_stderr(err):
                    cli.main(["mask", str(self.examples_dir / "customers.csv"), "--config", str(cfg_p), "--out", str(out4)])
                self.assertIn("Warning: Reading 'salt' from --config JSON file", err.getvalue())
            finally:
                if old_env is None:
                    os.environ.pop("SAFE_TABLE_SALT", None)
                else:
                    os.environ["SAFE_TABLE_SALT"] = old_env

    def test_vault_permissions_posix_and_plaintext_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            out_dir = tmp_p / "masked"
            vault_p = tmp_p / "vault.json"
            vault_p.write_text("{}", encoding="utf-8")
            if os.name == "posix":
                os.chmod(vault_p, 0o644)

            out = io.StringIO()
            with redirect_stdout(out):
                rc = cli.main(
                    [
                        "mask",
                        str(self.examples_dir / "customers.csv"),
                        "--keys", "customer_id",
                        "--salt", "vault-perm-salt",
                        "--out", str(out_dir),
                        "--vault", str(vault_p),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("UNENCRYPTED plaintext JSON", out.getvalue())
            if os.name == "posix":
                self.assertEqual(os.stat(vault_p).st_mode & 0o777, 0o600)

    def test_report_inconclusive_and_no_join_keys_states(self):
        tbl = TableData(
            name="metrics.csv",
            path=Path("metrics.csv"),
            fmt="csv",
            columns=["sku", "metric"],
            rows=[{"sku": "SKU-1", "metric": "100.00"}],
        )
        res = MaskingEngine(MaskConfig(salt="rep-salt", jitter={"metric": 0.05})).process_tables([tbl])
        self.assertEqual(res.leak_check.status, "inconclusive")

        html_out = render_html_report(res)
        md_out = render_markdown_report(res)
        json_out = json.loads(render_json_report(res))

        self.assertIn("safe-table Pseudonymization Audit Report", html_out)
        self.assertIn("INCONCLUSIVE", html_out)
        self.assertIn("N/A &middot; No Join Keys", html_out)
        self.assertNotIn("100% Preserved", html_out)
        self.assertIn("Verification Warnings", html_out)
        self.assertIn("Verification scope:", html_out)

        self.assertIn("INCONCLUSIVE", md_out)
        self.assertIn("## Verification Warnings", md_out)
        self.assertEqual(json_out["leak_check"]["status"], "inconclusive")
        self.assertGreaterEqual(len(json_out["leak_check"]["warnings"]), 1)

    def test_version_and_readme_pypi_urls_clean(self):
        repo_root = self.examples_dir.parent
        self.assertEqual(safe_table.__version__, "0.3.0")
        pyproj = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = "0.3.0"', pyproj)
        changelog = (repo_root / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## [0.2.3]", changelog)
        self.assertIn("## [0.3.0]", changelog)
        self.assertIn("## [0.2.4]", changelog)
        readme = (repo_root / "README.md").read_text(encoding="utf-8")
        self.assertIn("## Known Limitations and Security Considerations", readme)
        self.assertNotIn('src="docs/', readme)
        self.assertNotIn("(docs/", readme)
        self.assertNotIn("(examples/", readme)



    # ------------------------------------------------------------------
    # v0.2.2 Numeric Parsing, Decimal Precision & Locale Regression Tests
    # ------------------------------------------------------------------
    def test_022_backward_compat_api_positional_config_and_021_fixtures(self):
        cfg_pos = MaskConfig(
            "fixture-021-salt",
            ["customer_id"],
            [],
            [],
            [],
            {"annual_revenue": 0.05, "amount_usd": 0.05},
            0.0,
            0,
            "realistic",
            False,
        )
        self.assertEqual(cfg_pos.number_format, "dot")

        eng = MaskingEngine(cfg_pos)
        j_str, j_pair = eng.jitter_value("orders.csv", 0, "amount_usd", "18000.00", 0.05)
        self.assertIsInstance(j_str, str)
        self.assertIsNotNone(j_pair)
        self.assertIsInstance(j_pair[0], float)
        self.assertIsInstance(j_pair[1], float)

        res = eng.process_tables([self.customers, self.orders])
        self.assertEqual(
            [r["annual_revenue"] for r in res.masked_tables[0].rows[:5]],
            ["141610.14", "78762.20", "202345.03", "37904.45", "123333.62"],
        )
        self.assertEqual(
            [r["amount_usd"] for r in res.masked_tables[1].rows[:5]],
            ["18284.45", "4120.65", "7219.52", "30856.33", "3583.80"],
        )

        rep_data = json.loads(render_json_report(res))
        self.assertEqual(len(rep_data["jitter_summary"]), 2)
        for js in rep_data["jitter_summary"]:
            for key in ("table", "column", "count", "source_sum", "masked_sum", "sum_delta_pct", "max_row_delta_pct"):
                self.assertIn(key, js)
            self.assertEqual(js["skipped_unparsed"], 0)
            self.assertEqual(js["warnings"], [])
            self.assertFalse(js["sum_overflow"])
            self.assertIsNone(js["source_sum_decimal"])
            self.assertIsNone(js["masked_sum_decimal"])

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            with redirect_stdout(io.StringIO()):
                rc = cli.main(
                    [
                        "mask",
                        str(self.examples_dir / "customers.csv"),
                        str(self.examples_dir / "orders.csv"),
                        "--keys", "customer_id",
                        "--jitter", "annual_revenue:0.05,amount_usd:0.05",
                        "--salt", "fixture-021-salt",
                        "--out", str(out_dir),
                    ]
                )
            self.assertEqual(rc, 0)
            t_ord = load_table(out_dir / "orders.csv")
            self.assertEqual(
                [r["amount_usd"] for r in t_ord.rows[:5]],
                ["18284.45", "4120.65", "7219.52", "30856.33", "3583.80"],
            )

    def test_022_decimal_precision_and_round_half_even(self):
        self.assertEqual(DEFAULT_ROUNDING, ROUND_HALF_EVEN)

        p_int, err = parse_numeric("10", number_format="dot")
        self.assertIsNone(err)
        self.assertIsInstance(p_int.value, Decimal)
        self.assertEqual(format_numeric(Decimal("2.5"), p_int), "2")
        self.assertEqual(format_numeric(Decimal("3.5"), p_int), "4")

        p_dec2, _ = parse_numeric("$10.00", number_format="dot")
        self.assertEqual(format_numeric(Decimal("1.005"), p_dec2), "$1.00")
        self.assertEqual(format_numeric(Decimal("1.015"), p_dec2), "$1.02")
        self.assertEqual(format_numeric(Decimal("0.10") + Decimal("0.20"), p_dec2), "$0.30")

        p_hi, err = parse_numeric("12.1234567890123456", number_format="dot")
        self.assertIsNone(err)
        self.assertEqual(p_hi.value, Decimal("12.1234567890123456"))
        self.assertEqual(p_hi.decimals, 16)

        p_big, err = parse_numeric("12345678901234567890.12", number_format="dot")
        self.assertIsNone(err)
        self.assertEqual(p_big.value, Decimal("12345678901234567890.12"))
        self.assertEqual(format_numeric(p_big.value, p_big), "12345678901234567890.12")

        eng = MaskingEngine(MaskConfig(salt="dec-check", jitter={"amt": 0.05}))
        out_str, pair = eng.jitter_value_decimal("t.csv", 0, "amt", "12.1234567890123456", 0.05)
        self.assertIsNotNone(pair)
        self.assertIsInstance(pair[0], Decimal)
        self.assertIsInstance(pair[1], Decimal)
        self.assertEqual(len(out_str.split(".")[1]), 16)

    def test_022_signed_parenthesised_and_european_currency_formats(self):
        dot_samples = [
            ("-$500.00", lambda s: s.startswith("-$") and len(s.split(".")[1]) == 2),
            ("$-500.00", lambda s: s.startswith("$-") and len(s.split(".")[1]) == 2),
            ("+$1,250.50", lambda s: s.startswith("+$") and "," in s and len(s.split(".")[1]) == 2),
            ("$+1,250.50", lambda s: s.startswith("$+") and "," in s and len(s.split(".")[1]) == 2),
            ("($120.00)", lambda s: s.startswith("($") and s.endswith(")") and len(s.split(".")[1]) == 3),
            ("$(120.00)", lambda s: s.startswith("$(") and s.endswith(")")),
            ("(1,240.50)", lambda s: s.startswith("(") and s.endswith(")") and "," in s),
            ("(250.00)", lambda s: s.startswith("(") and s.endswith(")")),
            ("-£99.95", lambda s: s.startswith("-£")),
            ("-$ 400.00", lambda s: s.startswith("-$ ")),
            ("500.00 €", lambda s: s.endswith(" €")),
            ("(500.00 €)", lambda s: s.startswith("(") and s.endswith(" €)")),
        ]
        tbl_dot = TableData(
            "fin_dot.csv", Path("fin_dot.csv"), "csv", ["id", "amount"],
            [{"id": f"R{i}", "amount": v} for i, (v, _) in enumerate(dot_samples)],
        )
        res_dot = MaskingEngine(MaskConfig(salt="dot-fin", jitter={"amount": 0.05}, number_format="dot")).process_tables([tbl_dot])
        self.assertEqual(res_dot.jitter_summaries[0].count, len(dot_samples))
        self.assertEqual(res_dot.jitter_summaries[0].skipped_unparsed, 0)
        for i, (orig_v, pred) in enumerate(dot_samples):
            masked_v = res_dot.masked_tables[0].rows[i]["amount"]
            self.assertTrue(pred(masked_v), msg=f"Format broken for {orig_v!r} -> {masked_v!r}")
            p_orig, _ = parse_numeric(orig_v, number_format="dot")
            p_msk, err = parse_numeric(masked_v, number_format="dot")
            self.assertIsNone(err)
            delta_pct = abs(p_msk.value - p_orig.value) / abs(p_orig.value) * Decimal("100")
            self.assertLessEqual(delta_pct, Decimal("5.05"))
            self.assertEqual(p_orig.value < 0, p_msk.value < 0)

        eu_samples = [
            ("99,50", lambda s: "," in s and "." not in s and len(s.split(",")[1]) == 2),
            ("€99,50", lambda s: s.startswith("€") and "," in s),
            ("99,50 €", lambda s: s.endswith(" €") and "," in s),
            ("-€1.234,56", lambda s: s.startswith("-€") and "." in s and "," in s),
            ("(€1.234,56)", lambda s: s.startswith("(€") and s.endswith(")") and "." in s and "," in s),
            ("1.234.567,89", lambda s: s.count(".") == 2 and "," in s),
            ("1.234", lambda s: "." in s and "," not in s),
            ("1,234", lambda s: "," in s and len(s.split(",")[1]) == 3),
        ]
        tbl_eu = TableData(
            "fin_eu.csv", Path("fin_eu.csv"), "csv", ["id", "revenue"],
            [{"id": f"E{i}", "revenue": v} for i, (v, _) in enumerate(eu_samples)],
        )
        res_eu = MaskingEngine(MaskConfig(salt="eu-fin", jitter={"revenue": 0.05}, number_format="comma")).process_tables([tbl_eu])
        self.assertEqual(res_eu.jitter_summaries[0].count, len(eu_samples))
        self.assertEqual(res_eu.jitter_summaries[0].skipped_unparsed, 0)
        for i, (orig_v, pred) in enumerate(eu_samples):
            masked_v = res_eu.masked_tables[0].rows[i]["revenue"]
            self.assertTrue(pred(masked_v), msg=f"EU format broken for {orig_v!r} -> {masked_v!r}")
            p_orig, _ = parse_numeric(orig_v, number_format="comma")
            p_msk, err = parse_numeric(masked_v, number_format="comma")
            self.assertIsNone(err)
            delta_pct = abs(p_msk.value - p_orig.value) / abs(p_orig.value) * Decimal("100")
            self.assertLessEqual(delta_pct, Decimal("5.05"))

    def test_022_indian_322_grouping_cli_and_audit_reports(self):
        for raw, expected_dec in [
            ("₹1,23,456.78", Decimal("123456.78")),
            ("₹12,34,567.89", Decimal("1234567.89")),
            ("₹1,23,45,678.90", Decimal("12345678.90")),
            ("-₹1,23,456.78", Decimal("-123456.78")),
            ("(₹1,23,456.78)", Decimal("-123456.78")),
            ("1,23,45,67,89,01,234", Decimal("12345678901234")),
        ]:
            parsed, err = parse_numeric(raw, number_format="indian")
            self.assertIsNone(err, msg=f"Failed to parse {raw!r}: {err}")
            self.assertEqual(parsed.value, expected_dec)
            self.assertEqual(parsed.grouping, "indian")
            self.assertEqual(format_numeric(parsed.value, parsed), raw)

        p_99k, _ = parse_numeric("₹99,500.00", number_format="indian")
        self.assertEqual(format_numeric(Decimal("102485.00"), p_99k), "₹1,02,485.00")
        p_1lakh, _ = parse_numeric("₹1,01,000.00", number_format="indian")
        self.assertEqual(format_numeric(Decimal("98500.00"), p_1lakh), "₹98,500.00")

        tbl_in = TableData(
            "inr.csv", Path("inr.csv"), "csv", ["id", "revenue"],
            [
                {"id": "1", "revenue": "₹1,23,456.78"},
                {"id": "2", "revenue": "₹12,34,567.89"},
                {"id": "3", "revenue": "₹1,23,45,678.90"},
            ],
        )
        res_dot = MaskingEngine(MaskConfig(salt="in-salt", jitter={"revenue": 0.05}, number_format="dot")).process_tables([tbl_in])
        self.assertEqual(res_dot.masked_tables[0].rows[0]["revenue"], "₹1,23,456.78")
        self.assertEqual(res_dot.jitter_summaries[0].count, 0)
        self.assertEqual(res_dot.jitter_summaries[0].skipped_unparsed, 3)
        self.assertTrue(any("Indian 3-2-2" in w for w in res_dot.jitter_summaries[0].warnings))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src_csv = tmp_p / "india_sales.csv"
            out_dir = tmp_p / "masked"
            html_rep = tmp_p / "audit.html"
            md_rep = tmp_p / "audit.md"
            json_rep = tmp_p / "audit.json"
            src_csv.write_text(
                "customer_id,full_name,revenue\n"
                "CUST-1,Ananya Sharma,\"₹1,23,456.78\"\n"
                "CUST-2,Vikram Patel,\"₹12,34,567.89\"\n"
                "CUST-3,Priya Nair,\"₹1,23,45,678.90\"\n",
                encoding="utf-8",
            )
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = cli.main(
                    [
                        "mask", str(src_csv),
                        "--keys", "customer_id",
                        "--jitter-amounts", "0.05",
                        "--number-format", "indian",
                        "--salt", "india-cli-salt",
                        "--out", str(out_dir),
                        "--report", str(html_rep),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(err.getvalue(), "")
            m_tbl = load_table(out_dir / "india_sales.csv")
            for row in m_tbl.rows:
                val = row["revenue"]
                self.assertTrue(val.startswith("₹"))
                p_chk, p_err = parse_numeric(val, number_format="indian")
                self.assertIsNone(p_err)
                self.assertEqual(p_chk.grouping, "indian")
            self.assertIn("Jittered", html_rep.read_text(encoding="utf-8"))
            self.assertIn("Unchanged", html_rep.read_text(encoding="utf-8"))

            cfg_p = tmp_p / "in_policy.json"
            cfg_p.write_text(
                json.dumps({"keys": ["customer_id"], "jitter_amounts": 0.05, "number_format": "indian"}),
                encoding="utf-8",
            )
            with redirect_stdout(io.StringIO()):
                rc_md = cli.main(
                    ["mask", str(src_csv), "--config", str(cfg_p), "--salt", "india-cli-salt", "--out", str(tmp_p / "m2"), "--report", str(md_rep)]
                )
                rc_js = cli.main(
                    ["mask", str(src_csv), "--config", str(cfg_p), "--salt", "india-cli-salt", "--out", str(tmp_p / "m3"), "--report", str(json_rep)]
                )
            self.assertEqual(rc_md, 0)
            self.assertEqual(rc_js, 0)
            self.assertIn("| Jittered | Unchanged |", md_rep.read_text(encoding="utf-8"))
            jdata = json.loads(json_rep.read_text(encoding="utf-8"))
            self.assertEqual(jdata["jitter_summary"][0]["count"], 3)
            self.assertEqual(jdata["jitter_summary"][0]["skipped_unparsed"], 0)
            self.assertAlmostEqual(jdata["jitter_summary"][0]["source_sum"], 13703703.57, places=2)

    def test_022_auto_mode_ambiguity_refusal_and_mixed_locale_handling(self):
        tbl = TableData(
            "mixed.csv", Path("mixed.csv"), "csv", ["id", "amount"],
            [
                {"id": "1", "amount": "$1,234.56"},
                {"id": "2", "amount": "€1.234,56"},
                {"id": "3", "amount": "₹1,23,456.78"},
                {"id": "4", "amount": "1,234"},
                {"id": "5", "amount": "$1,000"},
                {"id": "6", "amount": "1.234"},
                {"id": "7", "amount": "12.345"},
                {"id": "8", "amount": "N/A"},
                {"id": "9", "amount": ""},
                {"id": "10", "amount": "99,50"},
                {"id": "11", "amount": "0.123"},
                {"id": "12", "amount": "1,234,567"},
                {"id": "13", "amount": "1.234.567"},
            ],
        )
        res = MaskingEngine(MaskConfig(salt="auto-salt", jitter={"amount": 0.05}, number_format="auto")).process_tables([tbl])
        rows = res.masked_tables[0].rows

        self.assertEqual(rows[3]["amount"], "1,234")
        self.assertEqual(rows[4]["amount"], "$1,000")
        self.assertEqual(rows[5]["amount"], "1.234")
        self.assertEqual(rows[6]["amount"], "12.345")
        self.assertEqual(rows[7]["amount"], "N/A")
        self.assertEqual(rows[8]["amount"], "")

        self.assertTrue(rows[0]["amount"].startswith("$") and "." in rows[0]["amount"])
        self.assertTrue(rows[1]["amount"].startswith("€") and "," in rows[1]["amount"])
        self.assertTrue(rows[2]["amount"].startswith("₹") and rows[2]["amount"].count(",") == 2)
        self.assertIn(",", rows[9]["amount"])
        self.assertTrue(rows[10]["amount"].startswith("0."))
        self.assertEqual(rows[11]["amount"].count(","), 2)
        self.assertEqual(rows[12]["amount"].count("."), 2)

        js = res.jitter_summaries[0]
        self.assertEqual(js.count, 7)
        self.assertEqual(js.skipped_unparsed, 5)
        self.assertTrue(any("mixed numeric conventions detected" in w for w in js.warnings))
        self.assertTrue(any("ambiguous separator" in w for w in js.warnings))

    def test_022_scientific_notation_and_exponent_boundaries(self):
        p1, _ = parse_numeric("9.99E+02", number_format="dot")
        self.assertEqual(format_numeric(Decimal("999.6"), p1), "1.00E+03")
        self.assertEqual(format_numeric(Decimal("999.4"), p1), "9.99E+02")

        p2, _ = parse_numeric("9.99e-01", number_format="dot")
        self.assertEqual(format_numeric(Decimal("0.9996"), p2), "1.00e00")

        p3, _ = parse_numeric("9.99e+01", number_format="dot")
        self.assertEqual(format_numeric(Decimal("0.9996"), p3), "1.00e+00")

        p4, _ = parse_numeric("9.99e-21", number_format="dot")
        self.assertEqual(format_numeric(Decimal("9.996e-21"), p4), "1.00e-20")

        p5, _ = parse_numeric("2,5E+03", number_format="comma")
        self.assertEqual(format_numeric(Decimal("2400"), p5), "2,4E+03")

        tbl = TableData(
            "sci.csv", Path("sci.csv"), "csv", ["id", "val"],
            [
                {"id": "1", "val": "2.5E+03"},
                {"id": "2", "val": "2.50E+03"},
                {"id": "3", "val": "1e5"},
                {"id": "4", "val": "-3.14e-2"},
                {"id": "5", "val": "$1.50E+06"},
                {"id": "6", "val": "1.23E+40"},
                {"id": "7", "val": "9.87E-30"},
            ],
        )
        res = MaskingEngine(MaskConfig(salt="sci-salt", jitter={"val": 0.05}, number_format="dot")).process_tables([tbl])
        self.assertEqual(res.jitter_summaries[0].count, 7)
        self.assertEqual(res.jitter_summaries[0].skipped_unparsed, 0)
        out_vals = [r["val"] for r in res.masked_tables[0].rows]
        self.assertRegex(out_vals[0], r"^\d\.\dE\+\d{2}$")
        self.assertRegex(out_vals[1], r"^\d\.\d{2}E\+\d{2}$")
        self.assertRegex(out_vals[2], r"^\de\d+$")
        self.assertRegex(out_vals[3], r"^-\d\.\d{2}e-\d+$")
        self.assertRegex(out_vals[4], r"^\$\d\.\d{2}E\+\d{2}$")
        self.assertRegex(out_vals[5], r"^\d\.\d{2}E\+40$")
        self.assertRegex(out_vals[6], r"^\d\.\d{2}E-(?:29|30|31)$")

    def test_022_boundaries_negative_zero_large_grouped_and_extreme_decimals(self):
        tbl = TableData(
            "zeros.csv", Path("zeros.csv"), "csv", ["id", "amt"],
            [
                {"id": "1", "amt": "-0"},
                {"id": "2", "amt": "-0.00"},
                {"id": "3", "amt": "-$0.00"},
                {"id": "4", "amt": "($0.00)"},
                {"id": "5", "amt": "(0.00)"},
                {"id": "6", "amt": "0"},
                {"id": "7", "amt": "$0"},
                {"id": "8", "amt": "500"},
                {"id": "9", "amt": "$1,250"},
                {"id": "10", "amt": "(1,250)"},
                {"id": "11", "amt": "123,456,789,012,345,678"},
                {"id": "12", "amt": "999999999999999999999999.99"},
                {"id": "13", "amt": "0.0000000000012345"},
            ],
        )
        res = MaskingEngine(MaskConfig(salt="zero-salt", jitter={"amt": 0.05}, number_format="dot")).process_tables([tbl])
        rows = [r["amt"] for r in res.masked_tables[0].rows]
        self.assertEqual(rows[0], "0")
        self.assertEqual(rows[1], "0.00")
        self.assertEqual(rows[2], "$0.00")
        self.assertEqual(rows[3], "$0.00")
        self.assertEqual(rows[4], "0.00")
        self.assertEqual(rows[5], "0")
        self.assertEqual(rows[6], "$0")
        self.assertNotIn(".", rows[7])
        self.assertTrue(rows[8].startswith("$") and "," in rows[8] and "." not in rows[8])
        self.assertTrue(rows[9].startswith("(") and rows[9].endswith(")") and "," in rows[9] and "." not in rows[9])
        self.assertEqual(rows[10].count(","), 5)
        self.assertEqual(len(rows[11].split(".")[1]), 2)
        self.assertEqual(len(rows[12].split(".")[1]), 16)
        self.assertEqual(res.jitter_summaries[0].skipped_unparsed, 0)

    def test_022_decimal_overflow_beyond_float64_and_strict_json(self):
        # 1. Positive and negative finite Decimals beyond IEEE-754 float64 (~1.797e308)
        for label, raw_val in [("pos_ovf.csv", "1.50E+400"), ("neg_ovf.csv", "-1.50E+400")]:
            tbl = TableData(label, Path(label), "csv", ["amt"], [{"amt": raw_val}])
            res = MaskingEngine(MaskConfig(salt="ovf-salt", jitter={"amt": 0.05})).process_tables([tbl])
            js = res.jitter_summaries[0]
            self.assertEqual(js.count, 1)
            self.assertTrue(js.sum_overflow)
            self.assertIsNone(js.source_sum)
            self.assertIsNone(js.masked_sum)
            self.assertIsNotNone(js.source_sum_decimal)
            self.assertIsNotNone(js.masked_sum_decimal)
            self.assertIsNotNone(js.sum_delta_pct)
            self.assertLessEqual(abs(js.sum_delta_pct), 5.05)
            self.assertTrue(any("exceeds IEEE-754 float64 range" in w for w in js.warnings))

            # Strict RFC 8259 JSON report (allow_nan=False) must succeed with null, NEVER Infinity
            json_str = render_json_report(res)
            self.assertNotIn("Infinity", json_str)
            self.assertNotIn("NaN", json_str)
            parsed_json = json.loads(json_str)
            js_json = parsed_json["jitter_summary"][0]
            self.assertIsNone(js_json["source_sum"])
            self.assertIsNone(js_json["masked_sum"])
            self.assertTrue(js_json["sum_overflow"])
            self.assertIsNotNone(js_json["source_sum_decimal"])
            self.assertIsNotNone(js_json["masked_sum_decimal"])

            # Markdown and HTML reports render cleanly with no Infinity and no format crash
            md_str = render_markdown_report(res)
            html_str = render_html_report(res)
            self.assertNotIn("Infinity", md_str)
            self.assertNotIn("Infinity", html_str)
            self.assertIn("(>float64)", md_str)
            self.assertIn("(&gt;float64)", html_str)

        # 2. Multi-row sum overflow (each row fits in float64, sum 2.00E+308 exceeds float64)
        tbl_sum_ovf = TableData(
            "sum_ovf.csv", Path("sum_ovf.csv"), "csv", ["amt"],
            [{"amt": "1.00E+308"}, {"amt": "1.00E+308"}],
        )
        res_sum = MaskingEngine(MaskConfig(salt="sum-ovf-salt", jitter={"amt": 0.05})).process_tables([tbl_sum_ovf])
        js_sum = res_sum.jitter_summaries[0]
        self.assertTrue(js_sum.sum_overflow)
        self.assertIsNone(js_sum.source_sum)
        self.assertIsNone(js_sum.masked_sum)
        self.assertEqual(js_sum.source_sum_decimal, "2E+308")
        json_sum = render_json_report(res_sum)
        self.assertNotIn("Infinity", json_sum)

        # 3. Backward-compatible jitter_value() raises OverflowError (never returns inf/-inf),
        #    while jitter_value_decimal() returns exact finite Decimals cleanly
        eng = MaskingEngine(MaskConfig(salt="ovf-salt", jitter={"amt": 0.05}))
        for raw_val in ("1.50E+400", "-1.50E+400"):
            with self.assertRaises(OverflowError):
                eng.jitter_value("ovf.csv", 0, "amt", raw_val, 0.05)
            d_str, d_pair = eng.jitter_value_decimal("ovf.csv", 0, "amt", raw_val, 0.05)
            self.assertIsNotNone(d_pair)
            self.assertIsInstance(d_pair[0], Decimal)
            self.assertIsInstance(d_pair[1], Decimal)
            self.assertTrue(d_pair[0].is_finite() and d_pair[1].is_finite())
            self.assertIn("E+400", d_str)

        # 4. CLI end-to-end with overflow CSV + JSON report succeeds cleanly without Infinity
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src_csv = tmp_p / "huge.csv"
            rep_json = tmp_p / "audit.json"
            src_csv.write_text("id,amt\n1,1.50E+400\n", encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = cli.main(
                    ["mask", str(src_csv), "--jitter", "amt:0.05", "--salt", "s", "--out", str(tmp_p / "m"), "--report", str(rep_json)]
                )
            self.assertEqual(rc, 0)
            self.assertNotIn("inf", out.getvalue().lower())
            self.assertIn("exceeds IEEE-754 float64 range", err.getvalue())
            self.assertNotIn("Infinity", rep_json.read_text(encoding="utf-8"))

    def test_022_invalid_currencies_malformed_and_invalid_jitter_fractions(self):
        bad_vals = [
            "USD 500",
            "$$100.00",
            "$100.00€",
            "€ 100 $",
            "(-500.00)",
            "--500.00",
            "1,23",
            "1,2345",
            "12,345,67",
            "1..23",
            "NaN",
            "inf",
            "-Infinity",
            "100%",
            "99,50",
            "1.234,56",
        ]
        tbl = TableData(
            "bad.csv", Path("bad.csv"), "csv", ["id", "amt"],
            [{"id": str(i), "amt": v} for i, v in enumerate(bad_vals)],
        )
        res = MaskingEngine(MaskConfig(salt="bad-salt", jitter={"amt": 0.05}, number_format="dot")).process_tables([tbl])
        for i, orig in enumerate(bad_vals):
            self.assertEqual(res.masked_tables[0].rows[i]["amt"], orig)
        js = res.jitter_summaries[0]
        self.assertEqual(js.count, 0)
        self.assertEqual(js.skipped_unparsed, len(bad_vals))
        self.assertTrue(any(f"total skipped: {len(bad_vals)}" in w for w in js.warnings))

        for bad_pct in (-0.01, 1.01, float("nan"), float("inf"), float("-inf"), True):
            with self.assertRaises(ValueError):
                MaskingEngine(MaskConfig(jitter={"amt": bad_pct}))
            with self.assertRaises(ValueError):
                MaskingEngine(MaskConfig(jitter_amounts=bad_pct))
            eng = MaskingEngine(MaskConfig(salt="s"))
            with self.assertRaises(ValueError):
                eng.jitter_value("t.csv", 0, "amt", "100.00", bad_pct)

        with self.assertRaises(ValueError):
            MaskingEngine(MaskConfig(number_format="invalid_locale"))

        eng0 = MaskingEngine(MaskConfig(salt="s", jitter={"amt": 0.0}))
        self.assertEqual(eng0.jitter_value("t.csv", 0, "amt", "$500.00", 0.0), ("$500.00", None))
        eng1 = MaskingEngine(MaskConfig(salt="s", jitter={"amt": 1.0}))
        out1, pair1 = eng1.jitter_value("t.csv", 0, "amt", "$500.00", 1.0)
        self.assertIsNotNone(pair1)
        self.assertGreaterEqual(pair1[1], 0.0)
        self.assertLessEqual(pair1[1], 1000.0)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src_csv = tmp_p / "c.csv"
            src_csv.write_text("revenue\n100.00\n", encoding="utf-8")
            for bad_args in (
                ["mask", str(src_csv), "--jitter", "revenue:1.5", "--out", str(tmp_p / "o1")],
                ["mask", str(src_csv), "--jitter", "revenue:-0.1", "--out", str(tmp_p / "o2")],
                ["mask", str(src_csv), "--jitter", "revenue:nan", "--out", str(tmp_p / "o3")],
                ["mask", str(src_csv), "--jitter-amounts", "1.2", "--out", str(tmp_p / "o4")],
                ["mask", str(src_csv), "--jitter-amounts", "-0.05", "--out", str(tmp_p / "o5")],
            ):
                err = io.StringIO()
                with redirect_stderr(err):
                    rc = cli.main(bad_args)
                self.assertEqual(rc, 2)
                self.assertIn("Error:", err.getvalue())

            bad_cfg = tmp_p / "bad_policy.json"
            bad_cfg.write_text(json.dumps({"jitter": {"revenue": 2.0}}), encoding="utf-8")
            err = io.StringIO()
            with redirect_stderr(err):
                rc = cli.main(["mask", str(src_csv), "--config", str(bad_cfg), "--out", str(tmp_p / "o6")])
            self.assertEqual(rc, 2)
            self.assertIn("Error:", err.getvalue())

    def test_022_warnings_and_reports_never_expose_raw_cell_data(self):
        sentinels = [
            "₹9,87,654.32",
            "€88,77",
            "SECRET_FIN_TOKEN_4242",
            "USD 777666",
            "$$555444.33",
            "1,234,56",
            "ACME_PRIVATE_MEMO_99",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src_csv = tmp_p / "sensitive_fin.csv"
            out_dir = tmp_p / "masked"
            html_rep = tmp_p / "rep.html"
            md_rep = tmp_p / "rep.md"
            json_rep = tmp_p / "rep.json"

            lines = ["customer_id,revenue"] + [f'CUST-{i},"{v}"' for i, v in enumerate(sentinels, start=1)]
            src_csv.write_text("\n".join(lines) + "\n", encoding="utf-8")

            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                rc1 = cli.main(
                    [
                        "mask", str(src_csv),
                        "--keys", "customer_id",
                        "--jitter", "revenue:0.05",
                        "--number-format", "dot",
                        "--salt", "priv-salt",
                        "--out", str(out_dir),
                        "--report", str(html_rep),
                    ]
                )
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                cli.main(
                    ["mask", str(src_csv), "--keys", "customer_id", "--jitter", "revenue:0.05", "--salt", "priv-salt", "--out", str(tmp_p / "m2"), "--report", str(md_rep)]
                )
                cli.main(
                    ["mask", str(src_csv), "--keys", "customer_id", "--jitter", "revenue:0.05", "--salt", "priv-salt", "--out", str(tmp_p / "m3"), "--report", str(json_rep)]
                )

            self.assertEqual(rc1, 0)
            all_outputs = "\n".join([
                stdout_buf.getvalue(),
                stderr_buf.getvalue(),
                html_rep.read_text(encoding="utf-8"),
                md_rep.read_text(encoding="utf-8"),
                json_rep.read_text(encoding="utf-8"),
            ])

            for raw_val in sentinels:
                self.assertNotIn(raw_val, all_outputs, msg=f"Raw cell value {raw_val!r} leaked in warnings/reports!")
            self.assertNotIn("987654", all_outputs)
            self.assertNotIn("777666", all_outputs)
            self.assertNotIn("555444", all_outputs)

            err_txt = stderr_buf.getvalue()
            self.assertIn("sensitive_fin.csv", err_txt)
            self.assertIn("revenue", err_txt)
            self.assertIn("row 1", err_txt)
            self.assertIn("skipped (", err_txt)
            self.assertIn(f"total skipped: {len(sentinels)}", err_txt)
            self.assertIn("Numeric Parsing Warnings", html_rep.read_text(encoding="utf-8"))
            self.assertIn("### Numeric Parsing Warnings", md_rep.read_text(encoding="utf-8"))



    # ------------------------------------------------------------------
    # v0.2.3 CSV/TSV Input Integrity Regression Tests
    # ------------------------------------------------------------------
    def test_023_encodings_utf8_bom_utf16_cp1252_latin1_and_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            sample_csv = (
                "customer_id,full_name,email,city\n"
                "CUST-1,José García,jose.garcia@demo.example,Málaga\n"
                "CUST-2,Zoë Müller,zoe.muller@demo.example,München\n"
            )

            # 1. Plain UTF-8, UTF-8 with BOM, UTF-16 LE with BOM, UTF-16 BE with BOM
            enc_cases = [
                ("plain_utf8.csv", sample_csv.encode("utf-8"), None),
                ("utf8_bom.csv", b"\xef\xbb\xbf" + sample_csv.encode("utf-8"), None),
                ("utf16_le_bom.csv", b"\xff\xfe" + sample_csv.encode("utf-16-le"), None),
                ("utf16_be_bom.csv", b"\xfe\xff" + sample_csv.encode("utf-16-be"), None),
                ("utf16_le_explicit.csv", sample_csv.encode("utf-16-le"), "utf-16-le"),
            ]
            for fname, raw_bytes, enc_override in enc_cases:
                p = tmp_p / fname
                p.write_bytes(raw_bytes)
                tbl = load_table(p, encoding=enc_override)
                self.assertEqual(tbl.columns, ["customer_id", "full_name", "email", "city"], msg=fname)
                self.assertEqual(len(tbl.rows), 2)
                self.assertEqual(tbl.rows[0]["full_name"], "José García")
                self.assertEqual(tbl.rows[1]["city"], "München")

            # 2. CP1252 (with € / smart-quote) & Latin-1: MUST fail strict UTF-8 by default, succeed with explicit override
            cp1252_text = (
                "customer_id,full_name,email,notes\n"
                "CUST-1,José García,jose@demo.example,Paid €150 — café\n"
            )
            cp_path = tmp_p / "win_cp1252.csv"
            cp_path.write_bytes(cp1252_text.encode("cp1252"))
            with self.assertRaises(CSVIntegrityError) as ctx_cp:
                load_table(cp_path)
            self.assertIn("strict UTF-8", str(ctx_cp.exception))
            self.assertIn("--encoding cp1252", str(ctx_cp.exception))
            self.assertNotIn("José", str(ctx_cp.exception))
            self.assertNotIn("jose@demo.example", str(ctx_cp.exception))

            tbl_cp = load_table(cp_path, encoding="cp1252")
            self.assertEqual(tbl_cp.rows[0]["full_name"], "José García")
            self.assertIn("€150", tbl_cp.rows[0]["notes"])

            latin_text = (
                "customer_id,full_name,email,city\n"
                "CUST-1,Françoise Renée,francoise@demo.example,Québec\n"
            )
            lat_path = tmp_p / "legacy_latin1.csv"
            lat_path.write_bytes(latin_text.encode("latin-1"))
            with self.assertRaises(CSVIntegrityError):
                load_table(lat_path)
            tbl_lat = load_table(lat_path, encoding="latin-1")
            self.assertEqual(tbl_lat.rows[0]["full_name"], "Françoise Renée")
            self.assertEqual(tbl_lat.rows[0]["city"], "Québec")

            # 3. Invalid bytes under explicit UTF-8 / ASCII, UTF-32 BOM rejected by default, unknown/non-text codec rejected
            bad_utf8 = tmp_p / "corrupt.csv"
            bad_utf8.write_bytes(b"id,name\n1,\xff\xfe\xfd\n")
            with self.assertRaises(CSVIntegrityError):
                load_table(bad_utf8, encoding="utf-8")

            utf32_p = tmp_p / "u32.csv"
            utf32_p.write_bytes(sample_csv.encode("utf-32"))
            with self.assertRaises(CSVIntegrityError) as ctx_u32:
                load_table(utf32_p)
            self.assertIn("UTF-32 BOM", str(ctx_u32.exception))

            with self.assertRaises(ValueError):
                load_table(cp_path, encoding="not-a-real-codec-xyz")
            with self.assertRaises(ValueError):
                load_table(cp_path, encoding="base64")
            with self.assertRaises(ValueError):
                load_table(cp_path, encoding="   ")

            # 4. UTF-16 without BOM read as UTF-8 catches NUL byte cleanly
            u16_nobom = tmp_p / "u16_nobom.csv"
            u16_nobom.write_bytes("a,b\n1,2\n".encode("utf-16-le"))
            with self.assertRaises(CSVIntegrityError) as ctx_nul:
                load_table(u16_nobom)
            self.assertIn("NUL byte", str(ctx_nul.exception))

    def test_023_delimiters_comma_tab_semicolon_pipe_and_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)

            # Default CSV (comma) and default TSV (tab)
            p_csv = tmp_p / "c.csv"
            p_csv.write_text("customer_id,full_name,email\nCUST-1,Alice Smith,alice@demo.example\n", encoding="utf-8")
            t_csv = load_table(p_csv)
            self.assertEqual(t_csv.delimiter, ",")
            self.assertEqual(t_csv.columns, ["customer_id", "full_name", "email"])

            p_tsv = tmp_p / "c.tsv"
            p_tsv.write_text("customer_id\tfull_name\temail\nCUST-1\tAlice Smith\talice@demo.example\n", encoding="utf-8")
            t_tsv = load_table(p_tsv)
            self.assertEqual(t_tsv.delimiter, "\t")
            self.assertEqual(t_tsv.rows[0]["full_name"], "Alice Smith")

            # Explicit semicolon and pipe delimiters
            p_semi = tmp_p / "eu.csv"
            p_semi.write_text('customer_id;full_name;notes\nCUST-1;Alice Smith;"Has ; semicolon"\n', encoding="utf-8")
            t_semi = load_table(p_semi, delimiter=";")
            self.assertEqual(t_semi.delimiter, ";")
            self.assertEqual(t_semi.columns, ["customer_id", "full_name", "notes"])
            self.assertEqual(t_semi.rows[0]["notes"], "Has ; semicolon")

            p_pipe = tmp_p / "pipe.csv"
            p_pipe.write_text('customer_id|full_name|notes\nCUST-1|Alice Smith|"Has | pipe"\n', encoding="utf-8")
            t_pipe = load_table(p_pipe, delimiter="|")
            self.assertEqual(t_pipe.delimiter, "|")
            self.assertEqual(t_pipe.rows[0]["notes"], "Has | pipe")

            # Default CSV reader does NOT silently guess ';' delimiter
            t_unguessed = load_table(p_semi)
            self.assertEqual(t_unguessed.columns, ["customer_id;full_name;notes"])

            # Invalid delimiters rejected cleanly
            for bad_d in ("", "::", "\n", "\r", '"', "\x00"):
                with self.assertRaises(ValueError):
                    load_table(p_csv, delimiter=bad_d)

            # CLI rejects invalid delimiter with exit code 2
            err = io.StringIO()
            with redirect_stderr(err):
                rc = cli.main(["scan", str(p_csv), "--delimiter", "::"])
            self.assertEqual(rc, 2)
            self.assertIn("Delimiter must be a single character", err.getvalue())

    def test_023_ragged_rows_short_long_multiline_and_privacy_safe_diagnostics(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            secret_name = "SECRET_PERSON_9988"
            secret_email = "secret.vip99@private.example"

            # Short row after a quoted multiline record (tests logical record vs physical line!)
            short_p = tmp_p / "short.csv"
            short_p.write_text(
                "customer_id,full_name,notes\n"
                f'CUST-1,"{secret_name}","line 1\nline 2\nline 3"\n'
                f"CUST-2,{secret_email}\n",
                encoding="utf-8",
            )
            with self.assertRaises(CSVIntegrityError) as ctx_s:
                load_table(short_p)
            msg_s = str(ctx_s.exception)
            self.assertIn(str(short_p), msg_s)
            self.assertIn("logical record 2", msg_s)
            self.assertIn("physical line 5", msg_s)
            self.assertIn("expected 3 field(s), found 2", msg_s)
            self.assertIn("fewer", msg_s)
            self.assertNotIn(secret_name, msg_s)
            self.assertNotIn(secret_email, msg_s)

            # Long row with extra trailing field
            long_p = tmp_p / "long.csv"
            long_p.write_text(
                "customer_id,full_name\n"
                f"CUST-1,{secret_name}\n"
                f"CUST-2,Normal,{secret_email}\n",
                encoding="utf-8",
            )
            with self.assertRaises(CSVIntegrityError) as ctx_l:
                load_table(long_p)
            msg_l = str(ctx_l.exception)
            self.assertIn("logical record 2", msg_l)
            self.assertIn("physical line 3", msg_l)
            self.assertIn("expected 2 field(s), found 3", msg_l)
            self.assertIn("more", msg_l)
            self.assertNotIn(secret_name, msg_l)
            self.assertNotIn(secret_email, msg_l)

            # Blank line inside CSV rejected as ragged 0-field row rather than silently skipped
            blank_line_p = tmp_p / "blank_line.csv"
            blank_line_p.write_text("a,b\n1,2\n\n3,4\n", encoding="utf-8")
            with self.assertRaises(CSVIntegrityError) as ctx_b:
                load_table(blank_line_p)
            self.assertIn("expected 2 field(s), found 0", str(ctx_b.exception))

            # CLI mask must fail (exit 2) and MUST NOT create output files on ragged input
            out_dir = tmp_p / "should_not_exist"
            err = io.StringIO()
            with redirect_stderr(err):
                rc = cli.main(["mask", str(short_p), "--out", str(out_dir)])
            self.assertEqual(rc, 2)
            self.assertFalse(out_dir.exists())
            self.assertNotIn(secret_name, err.getvalue())
            self.assertNotIn(secret_email, err.getvalue())

    def test_023_duplicate_blank_and_preserved_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)

            # Duplicate headers rejected with exact column name and 1-based positions
            dup_p = tmp_p / "dup.csv"
            dup_p.write_text(
                "customer_id,email,full_name,email\n"
                "CUST-1,first@demo.example,Alice,second@demo.example\n",
                encoding="utf-8",
            )
            with self.assertRaises(CSVIntegrityError) as ctx_d:
                load_table(dup_p)
            msg_d = str(ctx_d.exception)
            self.assertIn("Duplicate header(s)", msg_d)
            self.assertIn("'email' at columns 2, 4", msg_d)
            self.assertNotIn("first@demo.example", msg_d)
            self.assertNotIn("second@demo.example", msg_d)

            # Blank and whitespace-only headers rejected with exact 1-based positions
            blank_p = tmp_p / "blank_hdr.csv"
            blank_p.write_text("customer_id,,   ,email\nCUST-1,x,y,a@demo.example\n", encoding="utf-8")
            with self.assertRaises(CSVIntegrityError) as ctx_bl:
                load_table(blank_p)
            msg_bl = str(ctx_bl.exception)
            self.assertIn("Blank or whitespace-only header(s)", msg_bl)
            self.assertIn("2, 3", msg_bl)

            # Legitimate headers with casing and spaces are preserved verbatim (never trimmed or lowercased)
            legit_p = tmp_p / "legit_hdr.csv"
            legit_p.write_text("Customer_ID,  Lead Name ,ID,id\nC-1,Alice,10,20\n", encoding="utf-8")
            tbl = load_table(legit_p)
            self.assertEqual(tbl.columns, ["Customer_ID", "  Lead Name ", "ID", "id"])
            self.assertEqual(tbl.rows[0]["  Lead Name "], "Alice")
            self.assertEqual(tbl.rows[0]["ID"], "10")
            self.assertEqual(tbl.rows[0]["id"], "20")

    def test_023_quoting_multiline_crlf_lf_empty_trailing_and_malformed_quotes(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)

            # Complex valid CSV: quoted commas, escaped quotes, quoted multiline (LF & CRLF), empty & trailing empty fields
            complex_crlf = (
                "customer_id,full_name,agent_notes,trailing\r\n"
                'CUST-1,"Sharma, Ananya","Said ""hello""\r\non line 2, email ananya@demo.example",\r\n'
                'CUST-2,"", "",\r\n'
                "CUST-3,Bob Lee,,\r\n"
            )
            p_ok = tmp_p / "complex_crlf.csv"
            p_ok.write_bytes(complex_crlf.encode("utf-8"))
            tbl = load_table(p_ok)
            self.assertEqual(len(tbl.rows), 3)
            self.assertEqual(tbl.rows[0]["full_name"], "Sharma, Ananya")
            self.assertEqual(tbl.rows[0]["agent_notes"], 'Said "hello"\r\non line 2, email ananya@demo.example')
            self.assertEqual(tbl.rows[0]["trailing"], "")
            self.assertEqual(tbl.rows[1]["full_name"], "")
            self.assertEqual(tbl.rows[2]["agent_notes"], "")
            self.assertEqual(tbl.rows[2]["trailing"], "")

            # Round-trip save & reload preserves exact multiline/quoted structure
            saved_p = tmp_p / "re_saved.csv"
            save_table(tbl, saved_p)
            reloaded = load_table(saved_p)
            self.assertEqual(reloaded.columns, tbl.columns)
            self.assertEqual(reloaded.rows, tbl.rows)

            # LF endings + header-only CSV + completely empty CSV
            p_lf = tmp_p / "lf.csv"
            p_lf.write_bytes(b'a,b,c\n1,"x\ny",\n,,\n')
            t_lf = load_table(p_lf)
            self.assertEqual(t_lf.rows, [{"a": "1", "b": "x\ny", "c": ""}, {"a": "", "b": "", "c": ""}])

            p_hdr_only = tmp_p / "hdr_only.csv"
            p_hdr_only.write_text("a,b,c\n", encoding="utf-8")
            t_ho = load_table(p_hdr_only)
            self.assertEqual(t_ho.columns, ["a", "b", "c"])
            self.assertEqual(t_ho.rows, [])

            p_empty = tmp_p / "empty.csv"
            p_empty.write_text("", encoding="utf-8")
            t_emp = load_table(p_empty)
            self.assertEqual(t_emp.columns, [])
            self.assertEqual(t_emp.rows, [])

            # Malformed quoting cases MUST fail cleanly without leaking raw cell values
            secret_tok = "MALFORMED_SECRET_7788"
            malformed_cases = [
                ("unclosed.csv", f'id,note\n1,"{secret_tok},unclosed\n2,ok\n'),
                ("trailing_after_quote.csv", f'id,note\n1,"{secret_tok}"extra\n'),
                ("unescaped_inner_quote.csv", f'id,note\n1,"bad "{secret_tok}" quote"\n'),
                ("malformed_header.csv", f'"id,{secret_tok}\n1,2\n'),
            ]
            for fname, content in malformed_cases:
                mp = tmp_p / fname
                mp.write_text(content, encoding="utf-8")
                with self.assertRaises(CSVIntegrityError, msg=fname) as ctx_m:
                    load_table(mp)
                self.assertNotIn(secret_tok, str(ctx_m.exception))
                self.assertIn("Malformed CSV/TSV", str(ctx_m.exception))

    def test_023_full_cli_workflow_semicolon_cp1252_and_pipe_joins(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            # Linked European CP1252 + semicolon CSVs with quoted multiline notes & EU comma numbers
            c_path = tmp_p / "customers_eu.csv"
            o_path = tmp_p / "orders_eu.csv"
            c_text = (
                "customer_id;full_name;email;annual_revenue;agent_notes\r\n"
                'CUST-1;José García;jose.garcia@eu-demo.example;€1.234,56;"Line 1; José García\r\nEmail jose.garcia@eu-demo.example"\r\n'
                'CUST-2;Zoë Müller;zoe.muller@eu-demo.example;€2.500,00;"VIP ""Gold""; account CUST-2"\r\n'
            )
            o_text = (
                "order_id;customer_id;amount_usd;order_date\r\n"
                "ORD-1;CUST-1;€150,50;2025-01-10\r\n"
                "ORD-2;CUST-2;€320,25;2025-02-14\r\n"
                "ORD-3;CUST-1;€99,90;2025-03-01\r\n"
            )
            c_path.write_bytes(c_text.encode("cp1252"))
            o_path.write_bytes(o_text.encode("cp1252"))

            # 1. scan
            s_out = io.StringIO()
            with redirect_stdout(s_out):
                rc_s = cli.main(["scan", str(c_path), str(o_path), "--delimiter", ";", "--encoding", "cp1252"])
            self.assertEqual(rc_s, 0)
            self.assertIn("Suggested shared join keys (--keys): customer_id", s_out.getvalue())

            # 2. mask (via policy.json with delimiter & encoding)
            policy_p = tmp_p / "eu_policy.json"
            policy_p.write_text(
                json.dumps(
                    {
                        "keys": ["customer_id"],
                        "delimiter": ";",
                        "encoding": "cp1252",
                        "number_format": "comma",
                        "jitter_amounts": 0.05,
                    }
                ),
                encoding="utf-8",
            )
            out_dir = tmp_p / "masked_eu"
            vault_p = tmp_p / "eu_vault.json"
            m_out = io.StringIO()
            with redirect_stdout(m_out):
                rc_m = cli.main(
                    [
                        "mask", str(c_path), str(o_path),
                        "--config", str(policy_p),
                        "--salt", "eu-e2e-salt",
                        "--out", str(out_dir),
                        "--vault", str(vault_p),
                    ]
                )
            self.assertEqual(rc_m, 0)
            self.assertIn("[PRESERVED]", m_out.getvalue())
            self.assertIn("PASS", m_out.getvalue())

            # Verify masked outputs preserved ';' delimiter, UTF-8 encoding, multiline notes, and joins!
            mc = load_table(out_dir / "customers_eu.csv", delimiter=";")
            mo = load_table(out_dir / "orders_eu.csv", delimiter=";")
            self.assertEqual(mc.columns, ["customer_id", "full_name", "email", "annual_revenue", "agent_notes"])
            self.assertEqual(mo.columns, ["order_id", "customer_id", "amount_usd", "order_date"])
            self.assertEqual(mc.rows[0]["customer_id"], mo.rows[0]["customer_id"])
            self.assertEqual(mc.rows[0]["customer_id"], mo.rows[2]["customer_id"])
            self.assertEqual(mc.rows[1]["customer_id"], mo.rows[1]["customer_id"])
            self.assertIn("\n", mc.rows[0]["agent_notes"])
            self.assertNotIn("José García", mc.rows[0]["agent_notes"])
            self.assertNotIn("jose.garcia@eu-demo.example", mc.rows[0]["agent_notes"])

            # 3. verify using same --config (reads cp1252 source and UTF-8 masked with ';' delimiter)
            v_out = io.StringIO()
            with redirect_stdout(v_out):
                rc_v = cli.main(
                    [
                        "verify",
                        "--source", str(c_path), str(o_path),
                        "--masked", str(out_dir),
                        "--config", str(policy_p),
                    ]
                )
            self.assertEqual(rc_v, 0)
            self.assertIn("PASS:", v_out.getvalue())

            # 4. unmask preserves ';' delimiter and restores original José García & CUST-1
            restored_p = tmp_p / "restored_eu.csv"
            u_out = io.StringIO()
            with redirect_stdout(u_out):
                rc_u = cli.main(
                    [
                        "unmask", str(out_dir / "customers_eu.csv"),
                        "--delimiter", ";",
                        "--vault", str(vault_p),
                        "--out", str(restored_p),
                    ]
                )
            self.assertEqual(rc_u, 0)
            rc_tbl = load_table(restored_p, delimiter=";")
            self.assertEqual(rc_tbl.rows[0]["customer_id"], "CUST-1")
            self.assertEqual(rc_tbl.rows[0]["full_name"], "José García")
            self.assertEqual(rc_tbl.rows[1]["full_name"], "Zoë Müller")

            # 5. Pipe-delimited UTF-16 LE BOM cross-table join workflow + '\t' CLI escape
            p1 = tmp_p / "p_cust.csv"
            p2 = tmp_p / "p_ord.csv"
            p1.write_bytes((b"\xff\xfe" + "customer_id|full_name\nCUST-9|Aarav Rao\n".encode("utf-16-le")))
            p2.write_bytes((b"\xff\xfe" + "order_id|customer_id\nO-1|CUST-9\n".encode("utf-16-le")))
            p_out = tmp_p / "masked_pipe"
            with redirect_stdout(io.StringIO()):
                rc_pm = cli.main(["mask", str(p1), str(p2), "--delimiter", "|", "--keys", "customer_id", "--salt", "ps", "--out", str(p_out)])
                rc_pv = cli.main(["verify", "--source", str(p1), str(p2), "--masked", str(p_out), "--delimiter", "|", "--keys", "customer_id"])
            self.assertEqual(rc_pm, 0)
            self.assertEqual(rc_pv, 0)
            mp1 = load_table(p_out / "p_cust.csv", delimiter="|")
            mp2 = load_table(p_out / "p_ord.csv", delimiter="|")
            self.assertEqual(mp1.rows[0]["customer_id"], mp2.rows[0]["customer_id"])

            # Verify CLI '--delimiter \t' escape parses tab-delimited .csv cleanly
            tab_csv = tmp_p / "tab_named_csv.csv"
            tab_csv.write_text("customer_id\tfull_name\nCUST-7\tPriya Nair\n", encoding="utf-8")
            ts_out = io.StringIO()
            with redirect_stdout(ts_out):
                rc_ts = cli.main(["scan", str(tab_csv), "--delimiter", r"\t"])
            self.assertEqual(rc_ts, 0)
            self.assertIn("full_name", ts_out.getvalue())



    def test_023_explicit_utf8_bom_utf16_cp1252_latin1_and_conflicts_cli_and_api(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            csv_body = (
                "customer_id,full_name,email\n"
                "CUST-1,José García,jose.garcia@demo.example\n"
                "CUST-2,Zoë Müller,zoe.muller@demo.example\n"
            )
            utf8_bom_p = tmp_p / "bom_utf8.csv"
            utf8_bom_p.write_bytes(b"\xef\xbb\xbf" + csv_body.encode("utf-8"))

            # 1. Python API: UTF-8 BOM with None, explicit 'utf-8', and explicit 'utf-8-sig'
            for enc in (None, "utf-8", "utf-8-sig"):
                tbl = load_table(utf8_bom_p, encoding=enc)
                self.assertEqual(tbl.columns, ["customer_id", "full_name", "email"], msg=f"enc={enc!r}")
                self.assertFalse(tbl.columns[0].startswith("\ufeff"))
                self.assertEqual(tbl.rows[0]["customer_id"], "CUST-1")
                self.assertEqual(tbl.rows[0]["full_name"], "José García")

            # 2. CLI: UTF-8 BOM across scan, mask, verify with no flag, --encoding utf-8, --encoding utf-8-sig
            for tag, enc_flags in [
                ("auto", []),
                ("utf8", ["--encoding", "utf-8"]),
                ("utf8sig", ["--encoding", "utf-8-sig"]),
            ]:
                out_dir = tmp_p / f"out_{tag}"
                vault_p = tmp_p / f"vault_{tag}.json"
                rest_p = tmp_p / f"restored_{tag}.csv"

                s_out = io.StringIO()
                with redirect_stdout(s_out):
                    rc_s = cli.main(["scan", str(utf8_bom_p), "--keys", "customer_id", *enc_flags])
                self.assertEqual(rc_s, 0, msg=tag)
                self.assertIn("customer_id", s_out.getvalue())
                self.assertNotIn("\ufeff", s_out.getvalue())

                m_out = io.StringIO()
                with redirect_stdout(m_out):
                    rc_m = cli.main(
                        [
                            "mask", str(utf8_bom_p),
                            "--keys", "customer_id",
                            "--salt", "bom-cli-salt",
                            "--out", str(out_dir),
                            "--vault", str(vault_p),
                            *enc_flags,
                        ]
                    )
                self.assertEqual(rc_m, 0, msg=tag)
                self.assertIn("PASS", m_out.getvalue())

                m_tbl = load_table(out_dir / "bom_utf8.csv")
                self.assertEqual(m_tbl.columns, ["customer_id", "full_name", "email"])
                self.assertNotEqual(m_tbl.rows[0]["customer_id"], "CUST-1")

                v_out = io.StringIO()
                with redirect_stdout(v_out):
                    rc_v = cli.main(
                        [
                            "verify",
                            "--source", str(utf8_bom_p),
                            "--masked", str(out_dir / "bom_utf8.csv"),
                            "--keys", "customer_id",
                            *enc_flags,
                        ]
                    )
                self.assertEqual(rc_v, 0, msg=tag)
                self.assertIn("PASS:", v_out.getvalue())

                with redirect_stdout(io.StringIO()):
                    rc_u = cli.main(
                        ["unmask", str(out_dir / "bom_utf8.csv"), "--vault", str(vault_p), "--out", str(rest_p)]
                    )
                self.assertEqual(rc_u, 0, msg=tag)
                self.assertEqual(load_table(rest_p).rows[0]["customer_id"], "CUST-1")

            # 3. UTF-16 LE & BE with BOM via CLI (auto and explicit)
            for label, bom, codec in [
                ("le", b"\xff\xfe", "utf-16-le"),
                ("be", b"\xfe\xff", "utf-16-be"),
            ]:
                p16 = tmp_p / f"u16_{label}.csv"
                p16.write_bytes(bom + csv_body.encode(codec))
                out16 = tmp_p / f"out_u16_{label}"
                with redirect_stdout(io.StringIO()):
                    rc_auto = cli.main(["mask", str(p16), "--keys", "customer_id", "--salt", "u16", "--out", str(out16)])
                    rc_exp = cli.main(["verify", "--source", str(p16), "--masked", str(out16 / p16.name), "--keys", "customer_id", "--encoding", codec])
                    rc_gen = cli.main(["scan", str(p16), "--encoding", "utf-16"])
                self.assertEqual(rc_auto, 0)
                self.assertEqual(rc_exp, 0)
                self.assertEqual(rc_gen, 0)
                self.assertEqual(load_table(out16 / p16.name).columns, ["customer_id", "full_name", "email"])

            # 4. Explicit CP1252 and Latin-1 via CLI (scan -> mask -> verify -> unmask)
            for codec, note_char in [("cp1252", "€150"), ("latin-1", "Québec")]:
                p_leg = tmp_p / f"leg_{codec}.csv"
                p_leg.write_bytes(
                    f"customer_id,full_name,email,city\nCUST-1,Françoise Renée,f@demo.example,{note_char}\n".encode(codec)
                )
                out_leg = tmp_p / f"out_{codec}"
                v_leg = tmp_p / f"vault_{codec}.json"
                r_leg = tmp_p / f"rest_{codec}.csv"
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(cli.main(["scan", str(p_leg), "--encoding", codec]), 0)
                    self.assertEqual(
                        cli.main(["mask", str(p_leg), "--encoding", codec, "--keys", "customer_id", "--salt", "ls", "--out", str(out_leg), "--vault", str(v_leg)]),
                        0,
                    )
                    self.assertEqual(
                        cli.main(["verify", "--source", str(p_leg), "--masked", str(out_leg / p_leg.name), "--encoding", codec, "--keys", "customer_id"]),
                        0,
                    )
                    self.assertEqual(
                        cli.main(["unmask", str(out_leg / p_leg.name), "--vault", str(v_leg), "--out", str(r_leg)]),
                        0,
                    )
                restored_leg = load_table(r_leg)
                self.assertEqual(restored_leg.rows[0]["full_name"], "Françoise Renée")
                self.assertEqual(restored_leg.rows[0]["city"], note_char)

            # 5. Conflicting BOM / encoding pairs MUST fail with clear privacy-safe errors
            u16_le_p = tmp_p / "u16_le.csv"
            u16_be_p = tmp_p / "u16_be.csv"
            u8_plain_p = tmp_p / "u8_plain.csv"
            u8_plain_p.write_text(csv_body, encoding="utf-8")

            conflicts = [
                (u16_le_p, "utf-8"),
                (u16_le_p, "utf-16-be"),
                (u16_le_p, "cp1252"),
                (u16_be_p, "utf-16-le"),
                (utf8_bom_p, "utf-16"),
                (utf8_bom_p, "utf-16-le"),
                (u8_plain_p, "utf-16"),
            ]
            for fp, bad_enc in conflicts:
                with self.assertRaises(CSVIntegrityError, msg=f"{fp.name} with {bad_enc}") as ctx:
                    load_table(fp, encoding=bad_enc)
                err_msg = str(ctx.exception)
                self.assertNotIn("José", err_msg)
                self.assertNotIn("jose.garcia@demo.example", err_msg)

            # BOM-only UTF-8 file behaves cleanly as empty table
            bom_only = tmp_p / "bom_only.csv"
            bom_only.write_bytes(b"\xef\xbb\xbf")
            t_bo = load_table(bom_only, encoding="utf-8")
            self.assertEqual(t_bo.columns, [])
            self.assertEqual(t_bo.rows, [])

    def test_023_padded_headers_detected_while_preserving_exact_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            padded_p = tmp_p / "padded_headers.csv"
            # Use non-regex values in email/phone_number to prove HEADER detection (not just content regex) triggers,
            # plus mixed case, NON_PERSON_NAME_RE (' product_name '), and coexisting 'email' + ' email '
            padded_p.write_text(
                "customer_id, email , customer_name , phone_number ,  EMAIL  , product_name ,email\n"
                "CUST-1,placeholder-mail-1,Ananya Sharma,ext-101,placeholder-mail-2,Widget Pro,raw@demo.example\n"
                "CUST-2,placeholder-mail-3,Vikram Patel,ext-202,placeholder-mail-4,Widget Max,raw2@demo.example\n",
                encoding="utf-8",
            )
            tbl = load_table(padded_p)
            expected_cols = [
                "customer_id",
                " email ",
                " customer_name ",
                " phone_number ",
                "  EMAIL  ",
                " product_name ",
                "email",
            ]
            self.assertEqual(tbl.columns, expected_cols)

            scan = scan_table(tbl, explicit_keys=["customer_id"])
            by_col = {f.column: f.category for f in scan.findings}
            self.assertEqual(by_col["customer_id"], "key")
            self.assertEqual(by_col[" email "], "email")
            self.assertEqual(by_col[" customer_name "], "person_name")
            self.assertEqual(by_col[" phone_number "], "phone")
            self.assertEqual(by_col["  EMAIL  "], "email")
            self.assertEqual(by_col["email"], "email")
            self.assertNotIn(" product_name ", by_col)
            # Ensure no duplicate findings for any column
            self.assertEqual(len(scan.findings), len(by_col))

            # Full CLI mask + verify + unmask retains exact original padded headers in output
            out_dir = tmp_p / "masked_padded"
            vault_p = tmp_p / "padded_vault.json"
            rest_p = tmp_p / "restored_padded.csv"
            with redirect_stdout(io.StringIO()):
                rc_m = cli.main(
                    [
                        "mask", str(padded_p),
                        "--keys", "customer_id",
                        "--salt", "pad-salt",
                        "--out", str(out_dir),
                        "--vault", str(vault_p),
                    ]
                )
                rc_v = cli.main(
                    [
                        "verify",
                        "--source", str(padded_p),
                        "--masked", str(out_dir / "padded_headers.csv"),
                        "--keys", "customer_id",
                    ]
                )
                rc_u = cli.main(
                    ["unmask", str(out_dir / "padded_headers.csv"), "--vault", str(vault_p), "--out", str(rest_p)]
                )
            self.assertEqual(rc_m, 0)
            self.assertEqual(rc_v, 0)
            self.assertEqual(rc_u, 0)

            masked_tbl = load_table(out_dir / "padded_headers.csv")
            self.assertEqual(masked_tbl.columns, expected_cols)
            self.assertNotEqual(masked_tbl.rows[0][" email "], "placeholder-mail-1")
            self.assertNotEqual(masked_tbl.rows[0][" customer_name "], "Ananya Sharma")
            self.assertNotEqual(masked_tbl.rows[0][" phone_number "], "ext-101")
            self.assertNotEqual(masked_tbl.rows[0]["  EMAIL  "], "placeholder-mail-2")
            self.assertEqual(masked_tbl.rows[0][" product_name "], "Widget Pro")

            restored_tbl = load_table(rest_p)
            self.assertEqual(restored_tbl.columns, expected_cols)
            self.assertEqual(restored_tbl.rows[0][" customer_name "], "Ananya Sharma")
            self.assertEqual(restored_tbl.rows[0][" phone_number "], "ext-101")

    def test_023_public_api_surface_and_doc_delimiter_examples(self):
        # CSVIntegrityError is publicly exported; low-level csv_io helpers stay internal
        self.assertTrue(hasattr(safe_table, "CSVIntegrityError"))
        self.assertIn("CSVIntegrityError", safe_table.__all__)
        for internal_fn in (
            "read_delimited_table",
            "write_delimited_table",
            "validate_delimiter",
            "validate_encoding",
        ):
            self.assertFalse(hasattr(safe_table, internal_fn), msg=f"{internal_fn} should not be root-exported")
            self.assertNotIn(internal_fn, safe_table.__all__)

        # Docs must not contain broken escaped pipe delimiter example
        usage_txt = (self.examples_dir.parent / "docs" / "USAGE.md").read_text(encoding="utf-8")
        self.assertNotIn("--delimiter '\\|'", usage_txt)
        self.assertIn("--delimiter '|'", usage_txt)



    def test_023_utf8_bom_rejected_with_incompatible_explicit_codecs_api_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            secret_name = "CONFIDENTIAL_PERSON_4411"
            secret_email = "private.bom.user@secret.example"
            utf8_bom_p = tmp_p / "utf8_bom_sensitive.csv"
            utf8_bom_p.write_bytes(
                b"\xef\xbb\xbf"
                + f"customer_id,full_name,email\nCUST-1,{secret_name},{secret_email}\n".encode("utf-8")
            )

            # 1. Python API: UTF-8 BOM with cp1252, latin-1, and ascii must raise actionable, privacy-safe CSVIntegrityError
            for bad_enc in ("cp1252", "latin-1", "iso-8859-1", "ascii"):
                with self.assertRaises(CSVIntegrityError, msg=f"API encoding={bad_enc}") as ctx:
                    load_table(utf8_bom_p, encoding=bad_enc)
                msg = str(ctx.exception)
                self.assertIn("UTF-8 BOM", msg)
                self.assertIn(bad_enc, msg)
                self.assertIn("--encoding utf-8", msg)
                self.assertNotIn(secret_name, msg)
                self.assertNotIn(secret_email, msg)

            # 2. CLI: scan, mask, verify, and unmask must reject UTF-8 BOM with --encoding cp1252 / latin-1 (exit 2)
            out_dir = tmp_p / "should_not_be_created"
            vault_p = tmp_p / "dummy_vault.json"
            vault_p.write_text('{"version": "1.0", "reverse_map": {}}', encoding="utf-8")

            # Prepare a valid masked UTF-8 file to test verify source-encoding conflict too
            valid_masked = tmp_p / "valid_masked.csv"
            valid_masked.write_text("customer_id,full_name,email\nCUST-AAAA11,Maya Mehta,user_1111aaaa@example.invalid\n", encoding="utf-8")

            for bad_enc in ("cp1252", "latin-1"):
                cli_cases = [
                    ("scan", ["scan", str(utf8_bom_p), "--encoding", bad_enc]),
                    ("mask", ["mask", str(utf8_bom_p), "--encoding", bad_enc, "--out", str(out_dir)]),
                    ("verify", ["verify", "--source", str(utf8_bom_p), "--masked", str(valid_masked), "--encoding", bad_enc]),
                    ("unmask", ["unmask", str(utf8_bom_p), "--encoding", bad_enc, "--vault", str(vault_p), "--out", str(tmp_p / "restored.csv")]),
                ]
                for cmd_name, argv in cli_cases:
                    out_buf, err_buf = io.StringIO(), io.StringIO()
                    with redirect_stdout(out_buf), redirect_stderr(err_buf):
                        rc = cli.main(argv)
                    self.assertEqual(rc, 2, msg=f"{cmd_name} with {bad_enc}")
                    err_txt = err_buf.getvalue()
                    self.assertIn("UTF-8 BOM", err_txt, msg=f"{cmd_name} with {bad_enc}")
                    self.assertIn(bad_enc, err_txt, msg=f"{cmd_name} with {bad_enc}")
                    self.assertIn("--encoding utf-8", err_txt, msg=f"{cmd_name} with {bad_enc}")
                    self.assertNotIn(secret_name, err_txt)
                    self.assertNotIn(secret_email, err_txt)
                    self.assertNotIn(secret_name, out_buf.getvalue())
                    self.assertNotIn(secret_email, out_buf.getvalue())

            self.assertFalse(out_dir.exists())

            # 3. Verify matching UTF-8 BOM + utf-8 / utf-8-sig and UTF-32 BOM + utf-32 / utf-32-le still succeed
            self.assertEqual(load_table(utf8_bom_p, encoding="utf-8").columns, ["customer_id", "full_name", "email"])
            self.assertEqual(load_table(utf8_bom_p, encoding="utf-8-sig").columns, ["customer_id", "full_name", "email"])

            utf32_p = tmp_p / "u32_le.csv"
            utf32_p.write_bytes(b"\xff\xfe\x00\x00" + "customer_id,email\nCUST-1,a@demo.example\n".encode("utf-32-le"))
            self.assertEqual(load_table(utf32_p, encoding="utf-32").columns, ["customer_id", "email"])
            self.assertEqual(load_table(utf32_p, encoding="utf-32-le").columns, ["customer_id", "email"])
            with self.assertRaises(CSVIntegrityError):
                load_table(utf32_p, encoding="utf-32-be")



    # ------------------------------------------------------------------
    # v0.2.4 Excel Header Row Selection & Row-Width Integrity Tests
    # ------------------------------------------------------------------
    @staticmethod
    def _build_raw_xlsx(dest: Path, sheet_xml_specs):
        """
        Build a minimal valid OOXML .xlsx workbook using stdlib zipfile only.
        `sheet_xml_specs` is a list of (sheet_name, sheet_data_inner_xml, extra_after_sheetdata_xml).
        """
        ns_main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        ns_rel_doc = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        ns_rel_pkg = "http://schemas.openxmlformats.org/package/2006/relationships"

        sheets_tags = []
        wb_rels = []
        ct_overrides = [
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        ]
        ws_files = []

        for idx, (s_name, sheet_data_xml, extra_xml) in enumerate(sheet_xml_specs, start=1):
            rid = f"rId{idx}"
            sheets_tags.append(f'<sheet name="{s_name}" sheetId="{idx}" r:id="{rid}"/>')
            wb_rels.append(
                f'<Relationship Id="{rid}" '
                'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
                f'Target="worksheets/sheet{idx}.xml"/>'
            )
            ct_overrides.append(
                f'<Override PartName="/xl/worksheets/sheet{idx}.xml" '
                'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            )
            ws_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                f'<worksheet xmlns="{ns_main}" xmlns:r="{ns_rel_doc}">'
                f"<sheetData>{sheet_data_xml}</sheetData>"
                f"{extra_xml}"
                "</worksheet>"
            )
            ws_files.append((f"xl/worksheets/sheet{idx}.xml", ws_xml))

        wb_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<workbook xmlns="{ns_main}" xmlns:r="{ns_rel_doc}">'
            f"<sheets>{''.join(sheets_tags)}</sheets>"
            "</workbook>"
        )
        wb_rels_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{ns_rel_pkg}">{"".join(wb_rels)}</Relationships>'
        )
        root_rels_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{ns_rel_pkg}">'
            '<Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="xl/workbook.xml"/>'
            "</Relationships>"
        )
        ct_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            f"{''.join(ct_overrides)}"
            "</Types>"
        )

        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("[Content_Types].xml", ct_xml.encode("utf-8"))
            zf.writestr("_rels/.rels", root_rels_xml.encode("utf-8"))
            zf.writestr("xl/workbook.xml", wb_xml.encode("utf-8"))
            zf.writestr("xl/_rels/workbook.xml.rels", wb_rels_xml.encode("utf-8"))
            for member, xml_body in ws_files:
                zf.writestr(member, xml_body.encode("utf-8"))

    @classmethod
    def _build_titled_sales_fixture(cls, dest: Path, include_orders_sheet: bool = False):
        """
        Realistic XLSX fixture:
          Row 1: Merged title cell A1:D1 ("Customer Sales Report")
          Row 2: Completely blank row (omitted in Customers; explicit empty <row r="2"/> in Orders)
          Row 3: Headers (customer_id, customer_name, email, revenue)
          Row 4-5: Data rows with join key, PII, and numeric revenue
        """
        customers_rows = (
            '<row r="1">'
            '<c r="A1" t="inlineStr"><is><t>Customer Sales Report</t></is></c>'
            "</row>"
            '<row r="3">'
            '<c r="A3" t="inlineStr"><is><t>customer_id</t></is></c>'
            '<c r="B3" t="inlineStr"><is><t>customer_name</t></is></c>'
            '<c r="C3" t="inlineStr"><is><t>email</t></is></c>'
            '<c r="D3" t="inlineStr"><is><t>revenue</t></is></c>'
            "</row>"
            '<row r="4">'
            '<c r="A4" t="inlineStr"><is><t>C001</t></is></c>'
            '<c r="B4" t="inlineStr"><is><t>John Mercer</t></is></c>'
            '<c r="C4" t="inlineStr"><is><t>john.mercer@demo.example</t></is></c>'
            '<c r="D4"><v>500.00</v></c>'
            "</row>"
            '<row r="5">'
            '<c r="A5" t="inlineStr"><is><t>C002</t></is></c>'
            '<c r="B5" t="inlineStr"><is><t>Sarah Novak</t></is></c>'
            '<c r="C5" t="inlineStr"><is><t>sarah.novak@demo.example</t></is></c>'
            '<c r="D5"><v>700.00</v></c>'
            "</row>"
        )
        merge_xml = '<mergeCells count="1"><mergeCell ref="A1:D1"/></mergeCells>'
        specs = [("Customers", customers_rows, merge_xml)]

        if include_orders_sheet:
            orders_rows = (
                '<row r="1">'
                '<c r="A1" t="inlineStr"><is><t>Q4 Orders Summary</t></is></c>'
                "</row>"
                '<row r="2"/>'
                '<row r="3">'
                '<c r="A3" t="inlineStr"><is><t>order_id</t></is></c>'
                '<c r="B3" t="inlineStr"><is><t>customer_id</t></is></c>'
                '<c r="C3" t="inlineStr"><is><t>amount</t></is></c>'
                "</row>"
                '<row r="4">'
                '<c r="A4" t="inlineStr"><is><t>ORD-1</t></is></c>'
                '<c r="B4" t="inlineStr"><is><t>C001</t></is></c>'
                '<c r="C4"><v>250.00</v></c>'
                "</row>"
                '<row r="5">'
                '<c r="A5" t="inlineStr"><is><t>ORD-2</t></is></c>'
                '<c r="B5" t="inlineStr"><is><t>C002</t></is></c>'
                '<c r="C5"><v>420.00</v></c>'
                "</row>"
                '<row r="6">'
                '<c r="A6" t="inlineStr"><is><t>ORD-3</t></is></c>'
                '<c r="B6" t="inlineStr"><is><t>C001</t></is></c>'
                '<c r="C6"><v>150.00</v></c>'
                "</row>"
            )
            orders_merge = '<mergeCells count="1"><mergeCell ref="A1:C1"/></mergeCells>'
            specs.append(("Orders", orders_rows, orders_merge))

        cls._build_raw_xlsx(dest, specs)

    def test_024_xlsx_backward_compat_and_explicit_header_row_selection(self):
        # A. Conventional workbook without header_row still works identically
        conventional = load_tables(self.examples_dir / "crm_export.xlsx")
        self.assertEqual(len(conventional), 3)
        self.assertEqual(len(conventional[0].rows), 55)
        self.assertEqual(conventional[0].rows[0]["customer_id"], "CUST-1001")

        # Also works explicitly with header_row=1
        explicit_row1 = load_tables(self.examples_dir / "crm_export.xlsx", header_row=1)
        self.assertEqual(explicit_row1[0].columns, conventional[0].columns)
        self.assertEqual(explicit_row1[0].rows, conventional[0].rows)

        # B. Explicit header_row=3 on workbook with merged title (row 1) + blank row (row 2)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            wb_p = tmp_p / "sales_report.xlsx"
            self._build_titled_sales_fixture(wb_p, include_orders_sheet=False)

            # Without header_row, default row 1 has width 1 and row 3 has B3/C3/D3 -> MUST reject truncation!
            with self.assertRaises(ValueError) as ctx_def:
                load_table(wb_p)
            self.assertIn("row 3", str(ctx_def.exception))
            self.assertIn("B3", str(ctx_def.exception))

            # With header_row=3, extracts exact 4 columns and preserves both data rows (no row lost)
            tbl = load_table(wb_p, header_row=3)
            self.assertEqual(tbl.columns, ["customer_id", "customer_name", "email", "revenue"])
            self.assertEqual(len(tbl.rows), 2)
            self.assertEqual(tbl.rows[0]["customer_id"], "C001")
            self.assertEqual(tbl.rows[0]["customer_name"], "John Mercer")
            self.assertEqual(tbl.rows[0]["email"], "john.mercer@demo.example")
            self.assertEqual(tbl.rows[0]["revenue"], "500.00")
            self.assertEqual(tbl.rows[1]["customer_id"], "C002")
            self.assertEqual(tbl.rows[1]["revenue"], "700.00")

            # Fallback physical row order when <row> omits r attribute
            no_r_wb = tmp_p / "no_row_attr.xlsx"
            no_r_xml = (
                '<row><c r="A1" t="inlineStr"><is><t>Intro Banner</t></is></c></row>'
                "<row/>"
                '<row>'
                '<c r="A3" t="inlineStr"><is><t>customer_id</t></is></c>'
                '<c r="B3" t="inlineStr"><is><t>full_name</t></is></c>'
                "</row>"
                '<row>'
                '<c r="A4" t="inlineStr"><is><t>C001</t></is></c>'
                '<c r="B4" t="inlineStr"><is><t>Alice Lin</t></is></c>'
                "</row>"
            )
            self._build_raw_xlsx(no_r_wb, [("Sheet1", no_r_xml, "")])
            t_nor = load_table(no_r_wb, header_row=3)
            self.assertEqual(t_nor.columns, ["customer_id", "full_name"])
            self.assertEqual(t_nor.rows, [{"customer_id": "C001", "full_name": "Alice Lin"}])

            # header_row applies only to .xlsx; CSV/TSV/JSON/JSONL remain unchanged when valid header_row is passed
            csv_tbl = load_table(self.examples_dir / "customers.csv", header_row=3)
            self.assertEqual(len(csv_tbl.rows), 55)
            self.assertEqual(csv_tbl.columns[0], "customer_id")

    def test_024_xlsx_invalid_header_row_selections_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            wb_p = tmp_p / "titled.xlsx"
            self._build_titled_sales_fixture(wb_p, include_orders_sheet=True)

            # Row 0, negative, bool, float, string through Python API
            for bad in (0, -1, -5, True, False, 1.5, "3", [3]):
                with self.assertRaises(ValueError, msg=f"read_xlsx_sheets({bad!r})"):
                    read_xlsx_sheets(wb_p, header_row=bad)
                with self.assertRaises(ValueError, msg=f"load_tables({bad!r})"):
                    load_tables(wb_p, header_row=bad)
                with self.assertRaises(ValueError, msg=f"load_table({bad!r})"):
                    load_table(wb_p, header_row=bad)

            # Row beyond populated range
            with self.assertRaises(ValueError) as ctx_oob:
                read_xlsx_sheets(wb_p, header_row=99)
            self.assertIn("Header row 99 not found", str(ctx_oob.exception))
            self.assertIn("Customers", str(ctx_oob.exception))

            # Blank selected header row (row 2 is omitted in Customers and explicit empty <row r="2"/> in Orders)
            with self.assertRaises(ValueError) as ctx_blank_omit:
                read_xlsx_sheets(wb_p, selected_sheets=["Customers"], header_row=2)
            self.assertIn("Header row 2 not found", str(ctx_blank_omit.exception))

            with self.assertRaises(ValueError) as ctx_blank_explicit:
                read_xlsx_sheets(wb_p, selected_sheets=["Orders"], header_row=2)
            self.assertIn("Header row 2", str(ctx_blank_explicit.exception))
            self.assertIn("blank", str(ctx_blank_explicit.exception).lower())

            # Empty worksheet
            empty_wb = tmp_p / "empty.xlsx"
            self._build_raw_xlsx(empty_wb, [("EmptyTab", "", "")])
            # Default header_row=None returns empty table cleanly
            self.assertEqual(read_xlsx_sheets(empty_wb), [("EmptyTab", [], [])])
            # Explicit header_row=1 fails cleanly
            with self.assertRaises(ValueError) as ctx_emp:
                read_xlsx_sheets(empty_wb, header_row=1)
            self.assertIn("EmptyTab", str(ctx_emp.exception))

            # CLI rejects invalid --header-row and --masked-header-row cleanly with exit code 2
            for bad_cli in ("0", "-2", "abc", "2.5", ""):
                err = io.StringIO()
                with redirect_stderr(err):
                    rc = cli.main(["scan", str(wb_p), "--header-row", bad_cli])
                self.assertEqual(rc, 2, msg=f"CLI --header-row {bad_cli!r}")
                self.assertIn("Error:", err.getvalue())

            # Policy JSON rejects boolean/string/zero header_row
            for bad_json_val in (0, -1, True, "3", 2.5):
                pol_p = tmp_p / "bad_pol.json"
                pol_p.write_text(json.dumps({"header_row": bad_json_val}), encoding="utf-8")
                err = io.StringIO()
                with redirect_stderr(err):
                    rc = cli.main(["mask", str(wb_p), "--config", str(pol_p), "--out", str(tmp_p / "o")])
                self.assertEqual(rc, 2, msg=f"policy header_row={bad_json_val!r}")
                self.assertIn("Error:", err.getvalue())

    def test_024_xlsx_row_width_integrity_sparse_refs_and_privacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            secret_pii = "SECRET_VIP_SSN_999-88-7777"

            # Sparse row 4 has A4, C4, empty trailing E4 (ignored), and populated F4 (MUST fail without leaking secret_pii!)
            wide_wb = tmp_p / "wide_sparse.xlsx"
            wide_xml = (
                '<row r="1"><c r="A1" t="inlineStr"><is><t>Banner</t></is></c></row>'
                '<row r="3">'
                '<c r="A3" t="inlineStr"><is><t>customer_id</t></is></c>'
                '<c r="B3" t="inlineStr"><is><t>customer_name</t></is></c>'
                '<c r="C3" t="inlineStr"><is><t>revenue</t></is></c>'
                '<c r="D3" t="inlineStr"><is><t>   </t></is></c>'
                "</row>"
                '<row r="4">'
                '<c r="A4" t="inlineStr"><is><t>C001</t></is></c>'
                '<c r="C4"><v>500</v></c>'
                '<c r="E4" t="inlineStr"><is><t>   </t></is></c>'
                f'<c r="F4" t="inlineStr"><is><t>{secret_pii}</t></is></c>'
                "</row>"
            )
            self._build_raw_xlsx(wide_wb, [("SalesData", wide_xml, "")])

            with self.assertRaises(ValueError) as ctx_w:
                read_xlsx_sheets(wide_wb, header_row=3)
            msg = str(ctx_w.exception)
            self.assertIn("wide_sparse.xlsx", msg)
            self.assertIn("SalesData", msg)
            self.assertIn("row 4", msg)
            self.assertIn("F4", msg)
            self.assertNotIn("E4", msg)
            self.assertNotIn(secret_pii, msg)

            # Empty trailing cells beyond header width MUST NOT trigger a false error
            ok_trailing_wb = tmp_p / "empty_trailing.xlsx"
            ok_xml = (
                '<row r="1">'
                '<c r="A1" t="inlineStr"><is><t>customer_id</t></is></c>'
                '<c r="B1" t="inlineStr"><is><t>customer_name</t></is></c>'
                '<c r="C1" t="inlineStr"><is><t>revenue</t></is></c>'
                "</row>"
                '<row r="2">'
                '<c r="A2" t="inlineStr"><is><t>C001</t></is></c>'
                '<c r="C2"><v>500</v></c>'
                '<c r="E2" t="inlineStr"><is><t></t></is></c>'
                '<c r="F2" t="inlineStr"><is><t>   </t></is></c>'
                "</row>"
            )
            self._build_raw_xlsx(ok_trailing_wb, [("CleanTab", ok_xml, "")])
            parsed_ok = read_xlsx_sheets(ok_trailing_wb)
            self.assertEqual(parsed_ok[0][1], ["customer_id", "customer_name", "revenue"])
            self.assertEqual(parsed_ok[0][2], [{"customer_id": "C001", "customer_name": "", "revenue": "500"}])

            # Validation also catches populated overflow when default header_row=None is used
            default_ovf_wb = tmp_p / "default_ovf.xlsx"
            def_xml = (
                '<row r="1">'
                '<c r="A1" t="inlineStr"><is><t>id</t></is></c>'
                '<c r="B1" t="inlineStr"><is><t>name</t></is></c>'
                "</row>"
                '<row r="2">'
                '<c r="A2" t="inlineStr"><is><t>1</t></is></c>'
                '<c r="B2" t="inlineStr"><is><t>Alice</t></is></c>'
                f'<c r="D2" t="inlineStr"><is><t>{secret_pii}</t></is></c>'
                "</row>"
            )
            self._build_raw_xlsx(default_ovf_wb, [("Sheet1", def_xml, "")])
            with self.assertRaises(ValueError) as ctx_do:
                read_xlsx_sheets(default_ovf_wb)
            self.assertIn("row 2", str(ctx_do.exception))
            self.assertIn("D2", str(ctx_do.exception))
            self.assertNotIn(secret_pii, str(ctx_do.exception))

    def test_024_xlsx_multisheet_header_row_and_strict_sheet_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            wb_multi = tmp_p / "multi_titled.xlsx"
            self._build_titled_sales_fixture(wb_multi, include_orders_sheet=True)

            # All selected sheets read from physical row 3
            tables = load_tables(wb_multi, header_row=3)
            self.assertEqual([t.sheet_name for t in tables], ["Customers", "Orders"])
            self.assertEqual(tables[0].columns, ["customer_id", "customer_name", "email", "revenue"])
            self.assertEqual(tables[1].columns, ["order_id", "customer_id", "amount"])
            self.assertEqual(len(tables[0].rows), 2)
            self.assertEqual(len(tables[1].rows), 3)

            # Sheet filtering + missing worksheet error preserved
            only_orders = load_tables(wb_multi, sheets=["Orders"], header_row=3)
            self.assertEqual([t.sheet_name for t in only_orders], ["Orders"])
            with self.assertRaises(ValueError) as ctx_miss:
                load_tables(wb_multi, sheets=["NonExistent"], header_row=3)
            self.assertIn("not found", str(ctx_miss.exception))

            # If one selected sheet has an invalid (blank/missing) row 3, MUST fail rather than fall back!
            mismatch_wb = tmp_p / "mismatch_sheets.xlsx"
            good_s = (
                '<row r="1"><c r="A1" t="inlineStr"><is><t>Banner</t></is></c></row>'
                '<row r="3"><c r="A3" t="inlineStr"><is><t>id</t></is></c><c r="B3" t="inlineStr"><is><t>name</t></is></c></row>'
                '<row r="4"><c r="A4" t="inlineStr"><is><t>1</t></is></c><c r="B4" t="inlineStr"><is><t>Alice</t></is></c></row>'
            )
            bad_s = (
                '<row r="1"><c r="A1" t="inlineStr"><is><t>id</t></is></c><c r="B1" t="inlineStr"><is><t>name</t></is></c></row>'
                '<row r="2"><c r="A2" t="inlineStr"><is><t>1</t></is></c><c r="B2" t="inlineStr"><is><t>Alice</t></is></c></row>'
            )
            self._build_raw_xlsx(mismatch_wb, [("GoodSheet", good_s, ""), ("ShortSheet", bad_s, "")])
            with self.assertRaises(ValueError) as ctx_mm:
                load_tables(mismatch_wb, header_row=3)
            self.assertIn("ShortSheet", str(ctx_mm.exception))
            self.assertIn("Header row 3 not found", str(ctx_mm.exception))

            # Selecting only GoodSheet succeeds cleanly
            good_only = load_tables(mismatch_wb, sheets=["GoodSheet"], header_row=3)
            self.assertEqual(len(good_only), 1)
            self.assertEqual(good_only[0].rows[0]["name"], "Alice")

    def test_024_xlsx_end_to_end_cli_workflow_and_policy_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src_wb = tmp_p / "report_q4.xlsx"
            self._build_titled_sales_fixture(src_wb, include_orders_sheet=True)

            # 1. scan with --header-row 3
            s_out = io.StringIO()
            with redirect_stdout(s_out):
                rc_s = cli.main(["scan", str(src_wb), "--header-row", "3"])
            self.assertEqual(rc_s, 0)
            self.assertIn("customer_name", s_out.getvalue())
            self.assertIn("email", s_out.getvalue())
            self.assertIn("--header-row 3", s_out.getvalue())

            # 2. mask with --header-row 3
            out_dir = tmp_p / "masked"
            vault_p = tmp_p / "vault.json"
            m_out = io.StringIO()
            with redirect_stdout(m_out):
                rc_m = cli.main(
                    [
                        "mask", str(src_wb),
                        "--header-row", "3",
                        "--keys", "customer_id",
                        "--jitter-amounts", "0.05",
                        "--salt", "xlsx-024-salt",
                        "--out", str(out_dir),
                        "--vault", str(vault_p),
                    ]
                )
            self.assertEqual(rc_m, 0)
            self.assertIn("[PRESERVED]", m_out.getvalue())
            self.assertIn("PASS", m_out.getvalue())

            masked_wb = out_dir / "report_q4.xlsx"
            self.assertTrue(masked_wb.exists())

            # Masked workbook starts headers on row 1; verify joins preserved & PII actually masked
            m_tables = load_tables(masked_wb, header_row=1)
            self.assertEqual([t.sheet_name for t in m_tables], ["Customers", "Orders"])
            m_cust, m_ord = m_tables[0], m_tables[1]
            self.assertEqual(len(m_cust.rows), 2)
            self.assertEqual(len(m_ord.rows), 3)
            self.assertNotEqual(m_cust.rows[0]["customer_id"], "C001")
            self.assertNotEqual(m_cust.rows[0]["customer_name"], "John Mercer")
            self.assertNotEqual(m_cust.rows[0]["email"], "john.mercer@demo.example")
            self.assertEqual(m_cust.rows[0]["customer_id"], m_ord.rows[0]["customer_id"])
            self.assertEqual(m_cust.rows[0]["customer_id"], m_ord.rows[2]["customer_id"])
            self.assertEqual(m_cust.rows[1]["customer_id"], m_ord.rows[1]["customer_id"])

            # 3. verify with independent --header-row 3 (source) and --masked-header-row 1 (masked)
            v_out = io.StringIO()
            with redirect_stdout(v_out):
                rc_v = cli.main(
                    [
                        "verify",
                        "--source", str(src_wb),
                        "--masked", str(masked_wb),
                        "--header-row", "3",
                        "--masked-header-row", "1",
                        "--keys", "customer_id",
                    ]
                )
            self.assertEqual(rc_v, 0)
            self.assertIn("PASS:", v_out.getvalue())

            # Proves --masked-header-row is truly independent: passing wrong --masked-header-row 3 fails cleanly
            v_err = io.StringIO()
            with redirect_stderr(v_err):
                rc_v_bad = cli.main(
                    [
                        "verify",
                        "--source", str(src_wb),
                        "--masked", str(masked_wb),
                        "--header-row", "3",
                        "--masked-header-row", "9",
                        "--keys", "customer_id",
                    ]
                )
            self.assertEqual(rc_v_bad, 2)
            self.assertIn("Header row 9 not found", v_err.getvalue())

            # 4. unmask with --header-row 1 restores original PII and join keys
            restored_wb = tmp_p / "restored.xlsx"
            u_out = io.StringIO()
            with redirect_stdout(u_out):
                rc_u = cli.main(
                    [
                        "unmask", str(masked_wb),
                        "--header-row", "1",
                        "--vault", str(vault_p),
                        "--out", str(restored_wb),
                    ]
                )
            self.assertEqual(rc_u, 0)
            r_tables = load_tables(restored_wb, header_row=1)
            self.assertEqual(r_tables[0].rows[0]["customer_id"], "C001")
            self.assertEqual(r_tables[0].rows[0]["customer_name"], "John Mercer")
            self.assertEqual(r_tables[0].rows[0]["email"], "john.mercer@demo.example")
            self.assertEqual(r_tables[1].rows[0]["customer_id"], "C001")
            self.assertEqual(r_tables[1].rows[1]["customer_id"], "C002")

            # Also verify unmask works with --header-row 3 on a shifted masked workbook
            shifted_masked_wb = tmp_p / "shifted_masked.xlsx"
            shifted_xml = (
                '<row r="1"><c r="A1" t="inlineStr"><is><t>AI Output Banner</t></is></c></row>'
                '<row r="3">'
                '<c r="A3" t="inlineStr"><is><t>customer_id</t></is></c>'
                '<c r="B3" t="inlineStr"><is><t>customer_name</t></is></c>'
                "</row>"
                '<row r="4">'
                f'<c r="A4" t="inlineStr"><is><t>{m_cust.rows[0]["customer_id"]}</t></is></c>'
                f'<c r="B4" t="inlineStr"><is><t>{m_cust.rows[0]["customer_name"]}</t></is></c>'
                "</row>"
            )
            self._build_raw_xlsx(shifted_masked_wb, [("AIResult", shifted_xml, "")])
            restored_shifted = tmp_p / "restored_shifted.xlsx"
            with redirect_stdout(io.StringIO()):
                rc_us = cli.main(
                    [
                        "unmask", str(shifted_masked_wb),
                        "--header-row", "3",
                        "--vault", str(vault_p),
                        "--out", str(restored_shifted),
                    ]
                )
            self.assertEqual(rc_us, 0)
            rs_tbl = load_table(restored_shifted)
            self.assertEqual(rs_tbl.rows[0]["customer_id"], "C001")
            self.assertEqual(rs_tbl.rows[0]["customer_name"], "John Mercer")

            # 5. Policy configuration support (header_row & masked_header_row)
            pol_p = tmp_p / "xlsx_policy.json"
            pol_p.write_text(
                json.dumps(
                    {
                        "keys": ["customer_id"],
                        "jitter_amounts": 0.05,
                        "header_row": 3,
                        "masked_header_row": 1,
                    }
                ),
                encoding="utf-8",
            )
            out_pol = tmp_p / "masked_pol"
            with redirect_stdout(io.StringIO()):
                rc_pm = cli.main(["mask", str(src_wb), "--config", str(pol_p), "--salt", "ps", "--out", str(out_pol)])
                rc_pv = cli.main(["verify", "--source", str(src_wb), "--masked", str(out_pol / src_wb.name), "--config", str(pol_p)])
            self.assertEqual(rc_pm, 0)
            self.assertEqual(rc_pv, 0)

            # 6. CLI-over-policy precedence: policy has wrong header_row=99 & masked_header_row=99,
            #    explicit CLI --header-row 3 and --masked-header-row 1 MUST override and succeed
            wrong_pol = tmp_p / "wrong_pol.json"
            wrong_pol.write_text(
                json.dumps({"keys": ["customer_id"], "header_row": 99, "masked_header_row": 99}),
                encoding="utf-8",
            )
            out_override = tmp_p / "masked_override"
            with redirect_stdout(io.StringIO()):
                rc_om = cli.main(
                    ["mask", str(src_wb), "--config", str(wrong_pol), "--header-row", "3", "--salt", "ps", "--out", str(out_override)]
                )
                rc_ov = cli.main(
                    [
                        "verify",
                        "--source", str(src_wb),
                        "--masked", str(out_override / src_wb.name),
                        "--config", str(wrong_pol),
                        "--header-row", "3",
                        "--masked-header-row", "1",
                    ]
                )
            self.assertEqual(rc_om, 0)
            self.assertEqual(rc_ov, 0)



    def test_024_xlsx_row_and_cell_reference_consistency_and_privacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            secret_pii = "CONFIDENTIAL_ROWREF_LEAK_88421"

            # B. Missing row/@r attribute with inconsistent cell references (inferred row 2 has A3, B3)
            missing_r_bad = tmp_p / "missing_r_mismatch.xlsx"
            missing_r_xml = (
                '<row r="1"><c r="A1" t="inlineStr"><is><t>Sales Title</t></is></c></row>'
                "<row>"
                '<c r="A3" t="inlineStr"><is><t>customer_id</t></is></c>'
                '<c r="B3" t="inlineStr"><is><t>customer_name</t></is></c>'
                "</row>"
                "<row>"
                '<c r="A4" t="inlineStr"><is><t>C001</t></is></c>'
                f'<c r="B4" t="inlineStr"><is><t>{secret_pii}</t></is></c>'
                "</row>"
            )
            self._build_raw_xlsx(missing_r_bad, [("SalesSheet", missing_r_xml, "")])

            for hr in (None, 3):
                with self.assertRaises(ValueError, msg=f"header_row={hr!r}") as ctx_b:
                    read_xlsx_sheets(missing_r_bad, header_row=hr)
                msg_b = str(ctx_b.exception)
                self.assertIn("missing_r_mismatch.xlsx", msg_b)
                self.assertIn("SalesSheet", msg_b)
                self.assertIn("inferred physical row 2", msg_b)
                self.assertIn("A3, B3", msg_b)
                self.assertIn("inconsistent OOXML row and cell references", msg_b)
                self.assertNotIn(secret_pii, msg_b)

            # C. Explicit row/@r="2" with inconsistent cell references A3, B3
            explicit_r_bad = tmp_p / "explicit_r_mismatch.xlsx"
            explicit_r_xml = (
                '<row r="1"><c r="A1" t="inlineStr"><is><t>Banner</t></is></c></row>'
                '<row r="2">'
                f'<c r="A3" t="inlineStr"><is><t>{secret_pii}</t></is></c>'
                '<c r="B3" t="inlineStr"><is><t>John Mercer</t></is></c>'
                "</row>"
            )
            self._build_raw_xlsx(explicit_r_bad, [("ExplicitSheet", explicit_r_xml, "")])

            with self.assertRaises(ValueError) as ctx_c:
                read_xlsx_sheets(explicit_r_bad)
            msg_c = str(ctx_c.exception)
            self.assertIn("explicit_r_mismatch.xlsx", msg_c)
            self.assertIn("ExplicitSheet", msg_c)
            self.assertIn("declared physical row 2", msg_c)
            self.assertIn("A3, B3", msg_c)
            self.assertIn("inconsistent OOXML row and cell references", msg_c)
            self.assertNotIn(secret_pii, msg_c)

            # D. Conflicting cell references within one row (A2 and B3 inside row 2, and A3/B4 inside inferred row 2)
            mixed_refs_wb = tmp_p / "conflicting_in_row.xlsx"
            mixed_refs_xml = (
                '<row r="1">'
                '<c r="A1" t="inlineStr"><is><t>customer_id</t></is></c>'
                '<c r="B1" t="inlineStr"><is><t>customer_name</t></is></c>'
                "</row>"
                '<row r="2">'
                '<c r="A2" t="inlineStr"><is><t>C001</t></is></c>'
                f'<c r="B3" t="inlineStr"><is><t>{secret_pii}</t></is></c>'
                "</row>"
            )
            self._build_raw_xlsx(mixed_refs_wb, [("MixedRefs", mixed_refs_xml, "")])

            with self.assertRaises(ValueError) as ctx_d:
                read_xlsx_sheets(mixed_refs_wb)
            msg_d = str(ctx_d.exception)
            self.assertIn("conflicting_in_row.xlsx", msg_d)
            self.assertIn("MixedRefs", msg_d)
            self.assertIn("declared physical row 2", msg_d)
            self.assertIn("A2", msg_d)
            self.assertIn("B3", msg_d)
            self.assertIn("inconsistent OOXML row and cell references", msg_d)
            self.assertNotIn(secret_pii, msg_d)

            # E. Invalid non-empty explicit row/@r attributes ("0", "-1", "abc") must fail cleanly
            for label, bad_r in [("zero", "0"), ("negative", "-1"), ("non_numeric", "abc")]:
                bad_r_wb = tmp_p / f"bad_r_{label}.xlsx"
                bad_r_xml = (
                    f'<row r="{bad_r}">'
                    f'<c r="A1" t="inlineStr"><is><t>{secret_pii}</t></is></c>'
                    "</row>"
                )
                self._build_raw_xlsx(bad_r_wb, [("BadRowAttr", bad_r_xml, "")])
                with self.assertRaises(ValueError, msg=f"r={bad_r!r}") as ctx_e:
                    read_xlsx_sheets(bad_r_wb)
                msg_e = str(ctx_e.exception)
                self.assertIn(f"bad_r_{label}.xlsx", msg_e)
                self.assertIn("BadRowAttr", msg_e)
                self.assertIn(bad_r, msg_e)
                self.assertNotIn(secret_pii, msg_e)

            # Valid row with cells lacking r attributes continues using column-order fallback cleanly
            no_cell_r_wb = tmp_p / "no_cell_ref.xlsx"
            no_cell_r_xml = (
                '<row r="1">'
                '<c t="inlineStr"><is><t>customer_id</t></is></c>'
                '<c t="inlineStr"><is><t>customer_name</t></is></c>'
                "</row>"
                "<row>"
                '<c r="A2" t="inlineStr"><is><t>C001</t></is></c>'
                '<c t="inlineStr"><is><t>Alice Lin</t></is></c>'
                "</row>"
            )
            self._build_raw_xlsx(no_cell_r_wb, [("FallbackCols", no_cell_r_xml, "")])
            parsed_fb = read_xlsx_sheets(no_cell_r_wb)
            self.assertEqual(parsed_fb[0][1], ["customer_id", "customer_name"])
            self.assertEqual(parsed_fb[0][2], [{"customer_id": "C001", "customer_name": "Alice Lin"}])



    # ------------------------------------------------------------------
    # v0.3.0-A Single-Pass Entity Matching, Free-Text Scrubbing & EMAIL_RE Tests
    # ------------------------------------------------------------------
    def test_030a_short_keys_short_names_and_token_boundaries(self):
        # A & B & E & K: Short declared join keys (C01), short names (Bob, Li, May),
        # strict word/underscore boundaries, and single-char key warning.
        tbl = TableData(
            name="short_ents.csv",
            path=Path("short_ents.csv"),
            fmt="csv",
            columns=["customer_id", "full_name", "company", "agent_notes"],
            rows=[
                {
                    "customer_id": "C01",
                    "full_name": "Bob",
                    "company": "Bill",
                    "agent_notes": (
                        "Spoke to Bob (C01) and c01 about AC01, C01_suffix, "
                        "Marketing team, Billing report, and bobcat."
                    ),
                },
                {
                    "customer_id": "C001",
                    "full_name": "Mark",
                    "company": "IBM",
                    "agent_notes": (
                        "Mark met May and Li at IBM; we may follow up on C001 and C001_suffix."
                    ),
                },
                {
                    "customer_id": "X",
                    "full_name": "May",
                    "company": "Li",
                    "agent_notes": "Ordinary unrelated prose with X and may and li stays safe.",
                },
            ],
        )

        res = MaskingEngine(MaskConfig(salt="short-030a", keys=["customer_id"])).process_tables([tbl])
        rows = res.masked_tables[0].rows

        m_c01 = rows[0]["customer_id"]
        m_bob = rows[0]["full_name"]
        m_c001 = rows[1]["customer_id"]
        m_mark = rows[1]["full_name"]
        m_ibm = rows[1]["company"]
        m_may = rows[2]["full_name"]
        m_li = rows[2]["company"]

        # Row 0: Bob, (C01), c01 replaced; AC01, C01_suffix, Marketing, Billing, bobcat UNCHANGED
        n0 = rows[0]["agent_notes"]
        self.assertIn(m_bob, n0)
        self.assertEqual(n0.count(m_c01), 2)
        self.assertIn("AC01", n0)
        self.assertIn("C01_suffix", n0)
        self.assertIn("Marketing", n0)
        self.assertIn("Billing", n0)
        self.assertIn("bobcat", n0)

        # Row 1: Mark, May, Li, IBM, C001 replaced; lowercase 'may' and 'C001_suffix' UNCHANGED
        n1 = rows[1]["agent_notes"]
        self.assertIn(m_mark, n1)
        self.assertIn(m_may, n1)
        self.assertIn(m_li, n1)
        self.assertIn(m_ibm, n1)
        self.assertIn(m_c001, n1)
        self.assertIn("we may follow up", n1)
        self.assertIn("C001_suffix", n1)

        # Row 2: Single-char key 'X' masked in structured col, excluded from free text with warning
        self.assertNotEqual(rows[2]["customer_id"], "X")
        self.assertIn("with X and may and li", rows[2]["agent_notes"])
        self.assertTrue(any("single-character declared join key" in w for w in res.warnings))
        self.assertEqual(res.leak_check.status, "pass")

        # Verification MUST catch unmasked short key 'C01' or 'Bob' left in free text
        leaked_tbl = TableData(
            name="short_ents.csv",
            path=Path("short_ents.csv"),
            fmt="csv",
            columns=list(tbl.columns),
            rows=[dict(r) for r in rows],
        )
        leaked_tbl.rows[0]["agent_notes"] = "Leaked standalone key (C01) here."
        lc_key = verify_no_leaks([tbl], [leaked_tbl], config=MaskConfig(keys=["customer_id"]))
        self.assertEqual(lc_key.status, "fail")
        self.assertNotIn("C01", json.dumps(lc_key.leaks_found))

    def test_030a_hyphenated_identifier_boundaries_and_ordinary_punctuation(self):
        # F: Directly attached hyphenated IDs (C01-XYZ, XYZ-C01, CUST-1001-EXT, PRE-CUST-1001)
        # must NOT be partially replaced, while standalone entities with ordinary punctuation MUST match.
        tbl = TableData(
            name="hyphen_ids.csv",
            path=Path("hyphen_ids.csv"),
            fmt="csv",
            columns=["customer_id", "agent_notes"],
            rows=[
                {
                    "customer_id": "C01",
                    "agent_notes": (
                        "Keep C01-XYZ and XYZ-C01 untouched; mask (C01), C01, C01. C01: C01; C01 - VIP."
                    ),
                },
                {
                    "customer_id": "CUST-1001",
                    "agent_notes": (
                        'Keep CUST-1001-EXT and PRE-CUST-1001 untouched; mask "CUST-1001" and [CUST-1001]!'
                    ),
                },
            ],
        )
        res = MaskingEngine(MaskConfig(salt="hyph-salt", keys=["customer_id"])).process_tables([tbl])
        m_c01 = res.masked_tables[0].rows[0]["customer_id"]
        m_cust = res.masked_tables[0].rows[1]["customer_id"]
        n0 = res.masked_tables[0].rows[0]["agent_notes"]
        n1 = res.masked_tables[0].rows[1]["agent_notes"]

        self.assertIn("C01-XYZ", n0)
        self.assertIn("XYZ-C01", n0)
        self.assertEqual(n0.count(m_c01), 6)
        self.assertIn(f"({m_c01}), {m_c01}, {m_c01}. {m_c01}: {m_c01}; {m_c01} - VIP.", n0)

        self.assertIn("CUST-1001-EXT", n1)
        self.assertIn("PRE-CUST-1001", n1)
        self.assertEqual(n1.count(m_cust), 2)
        self.assertIn(f'"{m_cust}" and [{m_cust}]!', n1)

        # Shared verification matcher agrees: C01-XYZ / CUST-1001-EXT are NOT false-flagged as leaks
        self.assertEqual(res.leak_check.status, "pass")

    def test_030a_case_and_flexible_whitespace_matching_and_verification(self):
        # C & D & J: Case variants, multi-space variants, and repeated occurrences in one cell
        tbl = TableData(
            name="variants.csv",
            path=Path("variants.csv"),
            fmt="csv",
            columns=["customer_id", "full_name", "agent_notes"],
            rows=[
                {
                    "customer_id": "CUST-1001",
                    "full_name": "Ananya Sharma",
                    "agent_notes": (
                        "Customer ANANYA SHARMA and ananya sharma and Ananya  Sharma "
                        "and ANANYA    SHARMA called for cust-1001 and CUST-1001."
                    ),
                },
            ],
        )
        res = MaskingEngine(MaskConfig(salt="var-salt", keys=["customer_id"])).process_tables([tbl])
        m_id = res.masked_tables[0].rows[0]["customer_id"]
        m_name = res.masked_tables[0].rows[0]["full_name"]
        notes = res.masked_tables[0].rows[0]["agent_notes"]

        self.assertEqual(notes.count(m_name), 4)
        self.assertEqual(notes.count(m_id), 2)
        self.assertNotIn("ananya", notes.lower())
        self.assertNotIn("sharma", notes.lower())
        self.assertNotIn("cust-1001", notes.lower())
        self.assertEqual(res.leak_check.status, "pass")

        # Verification MUST catch case or flexible-whitespace variants left unmasked in free text
        for bad_note in (
            "Customer ANANYA SHARMA requested refund.",
            "Customer ananya sharma requested refund.",
            "Customer Ananya  Sharma requested refund.",
            "Customer ANANYA    SHARMA requested refund.",
            "Ticket for cust-1001.",
        ):
            leaked = TableData(
                name="variants.csv",
                path=Path("variants.csv"),
                fmt="csv",
                columns=["customer_id", "full_name", "agent_notes"],
                rows=[{"customer_id": m_id, "full_name": m_name, "agent_notes": bad_note}],
            )
            lc = verify_no_leaks([tbl], [leaked], config=MaskConfig(keys=["customer_id"]))
            self.assertEqual(lc.status, "fail", msg=f"Missed variant: {bad_note!r}")
            self.assertNotIn("Ananya", json.dumps(lc.leaks_found))
            self.assertNotIn("ANANYA", json.dumps(lc.leaks_found))

    def test_030a_no_cascading_replacement_and_overlapping_longest_match(self):
        # G: Genuine single-pass replacement prevents cascading double-replacement
        # (reproduces the exact salt 'cas-5' case where Acme Corp -> 'Harborline Tech' and 'Tech' is a raw entity)
        t_cascade = TableData(
            name="cascade.csv",
            path=Path("cascade.csv"),
            fmt="csv",
            columns=["customer_id", "full_name", "company", "agent_notes"],
            rows=[
                {
                    "customer_id": "CUST-1",
                    "full_name": "Ananya Sharma",
                    "company": "Tech",
                    "agent_notes": "Ananya Sharma works at Acme Corp.",
                },
                {
                    "customer_id": "CUST-2",
                    "full_name": "Maya",
                    "company": "Acme Corp",
                    "agent_notes": "Contact Maya at Tech.",
                },
            ],
        )
        res_cas = MaskingEngine(MaskConfig(salt="cas-5", keys=["customer_id"])).process_tables([t_cascade])
        m_name0 = res_cas.masked_tables[0].rows[0]["full_name"]
        m_acme = res_cas.masked_tables[0].rows[1]["company"]
        m_tech = res_cas.masked_tables[0].rows[0]["company"]
        m_maya = res_cas.masked_tables[0].rows[1]["full_name"]
        # Confirm this salt actually generates a pseudonym containing 'Tech'
        self.assertIn("Tech", m_acme)
        # Note 0 MUST contain the exact intact pseudonym m_acme (not corrupted by replacing 'Tech' inside it)
        self.assertEqual(res_cas.masked_tables[0].rows[0]["agent_notes"], f"{m_name0} works at {m_acme}.")
        self.assertEqual(res_cas.masked_tables[0].rows[1]["agent_notes"], f"Contact {m_maya} at {m_tech}.")

        # H: Deterministic leftmost-longest precedence on overlapping entities
        matcher = EntityMatcher.build(
            [
                EntityEntry("Acme", "ORG_SHORT", "company"),
                EntityEntry("Acme Corp", "ORG_MED", "company"),
                EntityEntry("Acme Corp Global", "ORG_LONG", "company"),
            ]
        )
        replaced, cnt = matcher.replace("Acme Corp Global acquired Acme Corp and Acme today.")
        self.assertEqual(cnt, 3)
        self.assertEqual(replaced, "ORG_LONG acquired ORG_MED and ORG_SHORT today.")

    def test_030a_normalisation_collisions_deterministic_and_privacy_safe(self):
        # I: Two distinct raw entities colliding after case/whitespace normalisation:
        # "John  Smith" and "john smith" -> exact matches keep their own pseudonym,
        # unseen variant "JOHN SMITH" resolves deterministically independent of input row order,
        # and a privacy-safe warning is surfaced without leaking raw names.
        rows_a = [
            {"customer_id": "CUST-1", "full_name": "John  Smith", "agent_notes": "Exact: John  Smith | Other: john smith | Variant: JOHN SMITH"},
            {"customer_id": "CUST-2", "full_name": "john smith", "agent_notes": "Only variant: JOHN    SMITH"},
        ]
        rows_b = list(reversed(rows_a))

        res_a = MaskingEngine(MaskConfig(salt="col-salt", keys=["customer_id"])).process_tables(
            [TableData("c.csv", Path("c.csv"), "csv", ["customer_id", "full_name", "agent_notes"], rows_a)]
        )
        res_b = MaskingEngine(MaskConfig(salt="col-salt", keys=["customer_id"])).process_tables(
            [TableData("c.csv", Path("c.csv"), "csv", ["customer_id", "full_name", "agent_notes"], rows_b)]
        )

        # Warnings emitted and privacy-safe (no raw PII)
        self.assertTrue(any("normalisation collision" in w for w in res_a.warnings))
        for w in res_a.warnings:
            self.assertNotIn("John", w)
            self.assertNotIn("Smith", w)
            self.assertNotIn("john", w)

        m_double = res_a.masked_tables[0].rows[0]["full_name"]
        m_lower = res_a.masked_tables[0].rows[1]["full_name"]
        self.assertNotEqual(m_double, m_lower)

        # Exact matches inside free text retain their own pseudonyms
        note0 = res_a.masked_tables[0].rows[0]["agent_notes"]
        self.assertIn(f"Exact: {m_double}", note0)
        self.assertIn(f"Other: {m_lower}", note0)

        # Unseen variant resolves identically regardless of input row encounter order
        var_a = res_a.masked_tables[0].rows[1]["agent_notes"]
        var_b = res_b.masked_tables[0].rows[0]["agent_notes"]
        self.assertEqual(var_a, var_b)

        # Verify CLI surfaces collision warning on stderr without leaking raw names
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src = tmp_p / "coll.csv"
            src.write_text(
                "customer_id,full_name,agent_notes\n"
                "CUST-1,John  Smith,Variant JOHN SMITH\n"
                "CUST-2,john smith,Another note\n",
                encoding="utf-8",
            )
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = cli.main(["mask", str(src), "--keys", "customer_id", "--salt", "col-salt", "--out", str(tmp_p / "m")])
            self.assertEqual(rc, 0)
            self.assertIn("normalisation collision", err_buf.getvalue())
            self.assertNotIn("John", err_buf.getvalue())
            self.assertNotIn("Smith", err_buf.getvalue())

    def test_030a_end_to_end_mask_scrub_vault_and_unmask_reversibility(self):
        # L: Full end-to-end CLI workflow proving unmask reversibility for structured columns,
        # short keys, short names, overlapping entities, repeated occurrences, canonical
        # restoration of case/whitespace variants, hyphenated boundaries, and no cascading edits.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src_csv = tmp_p / "e2e_scrub.csv"
            out_dir = tmp_p / "masked"
            vault_p = tmp_p / "vault.json"
            restored_csv = tmp_p / "restored.csv"

            src_csv.write_text(
                "customer_id,full_name,company,agent_notes\n"
                'C01,Ananya Sharma,OrbitSoft,"Ananya Sharma (C01) and ANANYA  SHARMA called about Acme Corp, C01-XYZ, and Marketing."\n'
                'CUST-1001,Bob,Acme Corp,"Bob met Ananya Sharma at Acme Corp Global; CUST-1001 and CUST-1001-EXT noted."\n'
                'CUST-1002,Mark,Acme Corp Global,"Repeated Mark and Mark reviewed Billing for Acme Corp Global and C01."\n',
                encoding="utf-8",
            )

            # 1-4. Mask structured PII, scrub free text, write vault
            m_out = io.StringIO()
            with redirect_stdout(m_out):
                rc_m = cli.main(
                    [
                        "mask", str(src_csv),
                        "--keys", "customer_id",
                        "--salt", "e2e-030a-salt",
                        "--out", str(out_dir),
                        "--vault", str(vault_p),
                    ]
                )
            self.assertEqual(rc_m, 0)
            self.assertIn("PASS", m_out.getvalue())

            # 5. Inspect masked output: no raw PII leaked, unrelated text preserved
            masked_tbl = load_table(out_dir / "e2e_scrub.csv")
            self.assertIn("C01-XYZ", masked_tbl.rows[0]["agent_notes"])
            self.assertIn("Marketing", masked_tbl.rows[0]["agent_notes"])
            self.assertIn("CUST-1001-EXT", masked_tbl.rows[1]["agent_notes"])
            self.assertIn("Billing", masked_tbl.rows[2]["agent_notes"])

            # Verify CLI passes cleanly
            with redirect_stdout(io.StringIO()):
                rc_v = cli.main(
                    [
                        "verify",
                        "--source", str(src_csv),
                        "--masked", str(out_dir / "e2e_scrub.csv"),
                        "--keys", "customer_id",
                    ]
                )
            self.assertEqual(rc_v, 0)

            # 6-7. Unmask and compare restored structured values & free-text entities
            with redirect_stdout(io.StringIO()):
                rc_u = cli.main(
                    [
                        "unmask", str(out_dir / "e2e_scrub.csv"),
                        "--vault", str(vault_p),
                        "--out", str(restored_csv),
                    ]
                )
            self.assertEqual(rc_u, 0)
            restored = load_table(restored_csv)

            self.assertEqual(restored.rows[0]["customer_id"], "C01")
            self.assertEqual(restored.rows[0]["full_name"], "Ananya Sharma")
            self.assertEqual(restored.rows[0]["company"], "OrbitSoft")
            self.assertEqual(restored.rows[1]["customer_id"], "CUST-1001")
            self.assertEqual(restored.rows[1]["full_name"], "Bob")
            self.assertEqual(restored.rows[1]["company"], "Acme Corp")
            self.assertEqual(restored.rows[2]["customer_id"], "CUST-1002")
            self.assertEqual(restored.rows[2]["full_name"], "Mark")
            self.assertEqual(restored.rows[2]["company"], "Acme Corp Global")

            # Free-text restoration: canonical structured entity form restored, unrelated text intact
            self.assertEqual(
                restored.rows[0]["agent_notes"],
                "Ananya Sharma (C01) and Ananya Sharma called about Acme Corp, C01-XYZ, and Marketing.",
            )
            self.assertEqual(
                restored.rows[1]["agent_notes"],
                "Bob met Ananya Sharma at Acme Corp Global; CUST-1001 and CUST-1001-EXT noted.",
            )
            self.assertEqual(
                restored.rows[2]["agent_notes"],
                "Repeated Mark and Mark reviewed Billing for Acme Corp Global and C01.",
            )

            # Dedicated cascading-hazard reversibility check: salt 'cas-5' maps Acme Corp -> 'Harborline Tech'
            # while 'Tech' is also a raw entity; single-pass scrubbing keeps 'Harborline Tech' intact and
            # vault unmasking restores both 'Acme Corp' and 'Tech' accurately.
            cas_tbl = TableData(
                name="cas_rt.csv",
                path=Path("cas_rt.csv"),
                fmt="csv",
                columns=["customer_id", "company", "agent_notes"],
                rows=[
                    {"customer_id": "C1", "company": "Tech", "agent_notes": "Partner Acme Corp met Tech."},
                    {"customer_id": "C2", "company": "Acme Corp", "agent_notes": "Follow up with Acme Corp."},
                ],
            )
            cas_res = MaskingEngine(MaskConfig(salt="cas-5", keys=["customer_id"])).process_tables([cas_tbl])
            m_acme = cas_res.masked_tables[0].rows[1]["company"]
            m_tech = cas_res.masked_tables[0].rows[0]["company"]
            self.assertIn("Tech", m_acme)
            self.assertEqual(cas_res.masked_tables[0].rows[0]["agent_notes"], f"Partner {m_acme} met {m_tech}.")
            cas_unmasked, _ = unmask_rows(cas_res.masked_tables[0], cas_res.vault)
            self.assertEqual(cas_unmasked.rows[0]["agent_notes"], "Partner Acme Corp met Tech.")
            self.assertEqual(cas_unmasked.rows[1]["agent_notes"], "Follow up with Acme Corp.")

    def test_030a_email_regex_functional_and_adversarial_scaling(self):
        import time

        # Functional valid cases (ordinary, plus addressing, underscores, subdomains, punctuation boundaries)
        valid_text = (
            "Reach sarah@example.com, (ananya.sharma+vip@northwind-demo.example), "
            "_admin_01@sub.mail.co.uk; or mailto:user-1%tag@a-b.io!"
        )
        self.assertEqual(
            EMAIL_RE.findall(valid_text),
            [
                "sarah@example.com",
                "ananya.sharma+vip@northwind-demo.example",
                "_admin_01@sub.mail.co.uk",
                "user-1%tag@a-b.io",
            ],
        )

        # Invalid cases (leading dot, repeated dots, malformed domains)
        invalid_text = (
            "Bad: .leading@example.com, user@.com, user@domain..com, "
            "user@localhost, @example.com, user@domain.c, plain/path/file.txt"
        )
        self.assertEqual(EMAIL_RE.findall(invalid_text), [])

        # Adversarial scaling test: compare 10x input growth (20,000 -> 200,000 chars)
        # Quadratic O(N^2) grows ~100x on 10x input; linear O(N) grows ~10x.
        # Assert scaling ratio stays far below quadratic (< 35x) on repeated runs.
        for label, builder in [
            ("no_at_repeated_dots", lambda n: "a." * (n // 2)),
            ("at_plus_malformed_domain", lambda n: "a@" + ("b." * (n // 2)) + "!"),
        ]:
            s_small = builder(20_000)
            s_large = builder(200_000)

            t0 = time.perf_counter()
            for _ in range(3):
                self.assertEqual(EMAIL_RE.findall(s_small), [])
            dt_small = (time.perf_counter() - t0) / 3.0

            t1 = time.perf_counter()
            for _ in range(3):
                self.assertEqual(EMAIL_RE.findall(s_large), [])
            dt_large = (time.perf_counter() - t1) / 3.0

            ratio = dt_large / max(dt_small, 1e-6)
            self.assertLess(
                ratio,
                35.0,
                msg=f"EMAIL_RE scaling on {label} looks super-linear: 20k={dt_small*1000:.2f}ms, 200k={dt_large*1000:.2f}ms, ratio={ratio:.1f}x",
            )



    def test_030a1_single_token_name_company_case_sensitive_and_warning_free(self):
        import warnings

        # A, B, C, D, E: Conservative case-sensitive policy for single-token person_name & company
        # (Mark, Bill) while retaining case/whitespace-insensitive matching for multi-word names
        # (Ananya Sharma, Acme Corp), verification consistency, and vault unmask reversibility.
        tbl = TableData(
            name="single_token_policy.csv",
            path=Path("single_token_policy.csv"),
            fmt="csv",
            columns=["customer_id", "full_name", "company", "agent_notes"],
            rows=[
                {
                    "customer_id": "CUST-101",
                    "full_name": "Mark",
                    "company": "Bill",
                    "agent_notes": (
                        "Please mark this ticket as urgent. Mark reviewed the ticket for Marketing. "
                        "Please pay the bill before Friday. Bill approved the payment for Billing."
                    ),
                },
                {
                    "customer_id": "CUST-102",
                    "full_name": "Ananya Sharma",
                    "company": "Acme Corp",
                    "agent_notes": (
                        "Multi-word variants: ANANYA SHARMA, ananya sharma, Ananya  Sharma at acme  corp."
                    ),
                },
            ],
        )

        cfg = MaskConfig(salt="a1-policy-salt", keys=["customer_id"])
        res = MaskingEngine(cfg).process_tables([tbl])
        rows = res.masked_tables[0].rows

        m_mark = rows[0]["full_name"]
        m_bill = rows[0]["company"]
        m_ananya = rows[1]["full_name"]
        m_acme = rows[1]["company"]

        # A & B: Lowercase 'mark' and 'bill' (and Marketing/Billing) stay untouched; exact 'Mark' & 'Bill' replaced
        n0 = rows[0]["agent_notes"]
        self.assertEqual(
            n0,
            f"Please mark this ticket as urgent. {m_mark} reviewed the ticket for Marketing. "
            f"Please pay the bill before Friday. {m_bill} approved the payment for Billing.",
        )

        # C: Multi-word person_name & company still match all case and whitespace variants
        n1 = rows[1]["agent_notes"]
        self.assertEqual(
            n1,
            f"Multi-word variants: {m_ananya}, {m_ananya}, {m_ananya} at {m_acme}.",
        )

        # D1: Verification PASSES when lowercase English words 'mark' and 'bill' remain in prose
        self.assertEqual(res.leak_check.status, "pass")
        self.assertTrue(res.leak_check.passed)

        # D2: Verification FAILS when exact-case 'Mark' or 'Bill' remains unmasked in free text
        for leaked_note, label in [
            ("Please mark this ticket as urgent. Mark reviewed the ticket.", "exact_Mark"),
            ("Please pay the bill before Friday. Bill approved the payment.", "exact_Bill"),
            ("Escalated for ANANYA SHARMA today.", "multiword_upper"),
            ("Escalated for Ananya  Sharma today.", "multiword_spaces"),
        ]:
            leaked_tbl = TableData(
                name="single_token_policy.csv",
                path=Path("single_token_policy.csv"),
                fmt="csv",
                columns=list(tbl.columns),
                rows=[
                    dict(rows[0], agent_notes=leaked_note),
                    dict(rows[1]),
                ],
            )
            lc = verify_no_leaks([tbl], [leaked_tbl], config=cfg)
            self.assertEqual(lc.status, "fail", msg=f"verify_no_leaks missed {label}")

        # D3: Verification PASSES when only ordinary lowercase 'mark' and 'bill' appear
        clean_prose_tbl = TableData(
            name="single_token_policy.csv",
            path=Path("single_token_policy.csv"),
            fmt="csv",
            columns=list(tbl.columns),
            rows=[
                dict(rows[0], agent_notes="Please mark this ticket and pay the bill."),
                dict(rows[1]),
            ],
        )
        lc_clean = verify_no_leaks([tbl], [clean_prose_tbl], config=cfg)
        self.assertEqual(lc_clean.status, "pass")

        # E: Unmask reversibility restores exact-case Mark, Bill, and canonical Ananya Sharma / Acme Corp
        restored, count = unmask_rows(res.masked_tables[0], res.vault)
        self.assertGreaterEqual(count, 10)
        self.assertEqual(restored.rows[0]["full_name"], "Mark")
        self.assertEqual(restored.rows[0]["company"], "Bill")
        self.assertEqual(
            restored.rows[0]["agent_notes"],
            "Please mark this ticket as urgent. Mark reviewed the ticket for Marketing. "
            "Please pay the bill before Friday. Bill approved the payment for Billing.",
        )
        self.assertEqual(
            restored.rows[1]["agent_notes"],
            "Multi-word variants: Ananya Sharma, Ananya Sharma, Ananya Sharma at Acme Corp.",
        )

        # Section 4: Compiling safe_table/matcher.py emits zero SyntaxWarning or DeprecationWarning
        matcher_file = self.examples_dir.parent / "safe_table" / "matcher.py"
        matcher_src = matcher_file.read_text(encoding="utf-8")
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            compile(matcher_src, str(matcher_file), "exec")
        escape_warnings = [
            w for w in caught if issubclass(w.category, (SyntaxWarning, DeprecationWarning))
        ]
        self.assertEqual(escape_warnings, [])



    # ------------------------------------------------------------------
    # v0.3.0-B.1 Table Identity, Structural Integrity & Status Semantics Tests
    # ------------------------------------------------------------------
    def test_030b_duplicate_source_basename_rejected_before_mask_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            dir_a = tmp_p / "dir_a"
            dir_b = tmp_p / "dir_b"
            out_dir = tmp_p / "masked_out"
            dir_a.mkdir()
            dir_b.mkdir()
            secret_email = "private.dup.user@corp.example"
            (dir_a / "customers.csv").write_text(
                f"customer_id,email\nCUST-1,{secret_email}\n", encoding="utf-8"
            )
            (dir_b / "customers.csv").write_text(
                "customer_id,tier\nCUST-2,Gold\n", encoding="utf-8"
            )

            # CLI mask must fail cleanly BEFORE creating out_dir or writing colliding outputs
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = cli.main(
                    [
                        "mask",
                        str(dir_a / "customers.csv"),
                        str(dir_b / "customers.csv"),
                        "--keys", "customer_id",
                        "--out", str(out_dir),
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertFalse(out_dir.exists())
            err_txt = err_buf.getvalue()
            self.assertIn("Duplicate source table/sheet identity 'customers.csv'", err_txt)
            self.assertNotIn(secret_email, err_txt)

            # Python API MaskingEngine.process_tables() and build_column_plans() also fail fast
            t_a = load_table(dir_a / "customers.csv")
            t_b = load_table(dir_b / "customers.csv")
            with self.assertRaises(ValueError) as ctx:
                MaskingEngine(MaskConfig(salt="dup-s", keys=["customer_id"])).process_tables([t_a, t_b])
            self.assertIn("customers.csv", str(ctx.exception))
            self.assertNotIn(secret_email, str(ctx.exception))

            # Duplicate workbook basename across distinct directories (different sheet names) also rejected
            wb_a = dir_a / "book.xlsx"
            wb_b = dir_b / "book.xlsx"
            write_xlsx_sheets(wb_a, [("SheetA", ["customer_id", "email"], [{"customer_id": "C1", "email": secret_email}])])
            write_xlsx_sheets(wb_b, [("SheetB", ["customer_id", "tier"], [{"customer_id": "C2", "tier": "Pro"}])])
            t_wba = load_tables(wb_a)[0]
            t_wbb = load_tables(wb_b)[0]
            with self.assertRaises(ValueError) as ctx_wb:
                MaskingEngine(MaskConfig(salt="dup-wb", keys=["customer_id"])).process_tables([t_wba, t_wbb])
            self.assertIn("book.xlsx", str(ctx_wb.exception))
            self.assertNotIn(secret_email, str(ctx_wb.exception))

    def test_030b_duplicate_source_and_masked_names_never_pass(self):
        # Case A: duplicate source & masked names where dir_a email is UNMASKED -> must FAIL (no plan overwrite!)
        s_dup1 = TableData("customers.csv", Path("dir_a/customers.csv"), "csv", ["customer_id", "email"], [{"customer_id": "CUST-1", "email": "leak.dup@corp.example"}])
        s_dup2 = TableData("customers.csv", Path("dir_b/customers.csv"), "csv", ["customer_id", "tier"], [{"customer_id": "CUST-2", "tier": "Gold"}])
        m_dup1_leak = TableData("customers.csv", Path("msk_a/customers.csv"), "csv", ["customer_id", "email"], [{"customer_id": "CUST-AA11BB", "email": "leak.dup@corp.example"}])
        m_dup2_ok = TableData("customers.csv", Path("msk_b/customers.csv"), "csv", ["customer_id", "tier"], [{"customer_id": "CUST-CC22DD", "tier": "Gold"}])

        res_leak = verify_no_leaks([s_dup1, s_dup2], [m_dup1_leak, m_dup2_ok], config=MaskConfig(keys=["customer_id"]))
        self.assertEqual(res_leak.status, "fail")
        self.assertFalse(res_leak.passed)
        self.assertGreaterEqual(len(res_leak.leaks_found), 1)
        self.assertTrue(any("Duplicate source" in w for w in res_leak.warnings))

        # Case B: duplicate names even when ALL values are masked -> INCONCLUSIVE (never PASS!)
        m_dup1_clean = TableData("customers.csv", Path("msk_a/customers.csv"), "csv", ["customer_id", "email"], [{"customer_id": "CUST-AA11BB", "email": "user_1111aaaa@example.invalid"}])
        res_ambig = verify_no_leaks([s_dup1, s_dup2], [m_dup1_clean, m_dup2_ok], config=MaskConfig(keys=["customer_id"]))
        self.assertEqual(res_ambig.status, "inconclusive")
        self.assertFalse(res_ambig.passed)
        self.assertTrue(any("Duplicate source" in w for w in res_ambig.warnings))
        self.assertTrue(any("Duplicate masked" in w for w in res_ambig.warnings))

    def test_030b_one_to_many_and_many_to_one_mapping_refused(self):
        s1 = TableData("customers.csv", Path("dir_a/customers.csv"), "csv", ["customer_id", "email"], [{"customer_id": "CUST-1", "email": "alice@demo.example"}])
        s2 = TableData("customers.csv", Path("dir_b/customers.csv"), "csv", ["customer_id", "tier"], [{"customer_id": "CUST-2", "tier": "Gold"}])
        m1 = TableData("customers.csv", Path("msk_a/customers.csv"), "csv", ["customer_id", "email"], [{"customer_id": "CUST-AA11BB", "email": "user_1111aaaa@example.invalid"}])
        m2 = TableData("customers.csv", Path("msk_b/customers.csv"), "csv", ["customer_id", "email"], [{"customer_id": "CUST-CC22DD", "email": "user_2222bbbb@example.invalid"}])

        # One-to-many: 1 source vs 2 duplicate masked tables -> INCONCLUSIVE (never PASS)
        res_1m = verify_no_leaks([s1], [m1, m2], config=MaskConfig(keys=["customer_id"]))
        self.assertEqual(res_1m.status, "inconclusive")
        self.assertFalse(res_1m.passed)
        self.assertTrue(any("Duplicate masked" in w for w in res_1m.warnings))

        # Many-to-one: 2 duplicate source tables vs 1 masked table -> INCONCLUSIVE (never PASS)
        res_m1 = verify_no_leaks([s1, s2], [m1], config=MaskConfig(keys=["customer_id"]))
        self.assertEqual(res_m1.status, "inconclusive")
        self.assertFalse(res_m1.passed)
        self.assertTrue(any("Duplicate source" in w for w in res_m1.warnings))

    def test_030b_extra_masked_table_and_worksheet_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src_dir = tmp_p / "src"
            msk_dir = tmp_p / "msk"
            src_dir.mkdir()
            msk_dir.mkdir()

            (src_dir / "customers.csv").write_text("customer_id,email\nCUST-1,alice@demo.example\n", encoding="utf-8")
            (msk_dir / "customers.csv").write_text("customer_id,email\nCUST-AA11BB,user_1111aaaa@example.invalid\n", encoding="utf-8")
            (msk_dir / "extra_dump.csv").write_text("customer_id,email\nCUST-999,vip.raw@secret.example\n", encoding="utf-8")

            err_csv = io.StringIO()
            with redirect_stderr(err_csv):
                rc_csv = cli.main(["verify", "--source", str(src_dir), "--masked", str(msk_dir), "--keys", "customer_id"])
            self.assertEqual(rc_csv, 1)
            self.assertIn("FAIL:", err_csv.getvalue())
            self.assertIn("Structural failure:", err_csv.getvalue())
            self.assertIn("extra_dump.csv", err_csv.getvalue())
            self.assertNotIn("vip.raw@secret.example", err_csv.getvalue())

            # Extra workbook worksheet
            wb_src = tmp_p / "book_src.xlsx"
            wb_msk = tmp_p / "book_msk.xlsx"
            write_xlsx_sheets(wb_src, [("Customers", ["customer_id", "email"], [{"customer_id": "CUST-1", "email": "alice@demo.example"}])])
            write_xlsx_sheets(
                wb_msk,
                [
                    ("Customers", ["customer_id", "email"], [{"customer_id": "CUST-AA11BB", "email": "user_1111aaaa@example.invalid"}]),
                    ("RawBackup", ["customer_id", "email"], [{"customer_id": "CUST-999", "email": "vip.raw@secret.example"}]),
                ],
            )
            err_wb = io.StringIO()
            with redirect_stderr(err_wb):
                rc_wb = cli.main(["verify", "--source", str(wb_src), "--masked", str(wb_msk), "--keys", "customer_id"])
            self.assertEqual(rc_wb, 1)
            self.assertIn("FAIL:", err_wb.getvalue())
            self.assertIn("RawBackup", err_wb.getvalue())

    def test_030b_missing_masked_table_and_worksheet_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src_dir = tmp_p / "src"
            msk_dir = tmp_p / "msk"
            src_dir.mkdir()
            msk_dir.mkdir()

            (src_dir / "customers.csv").write_text("customer_id,email\nCUST-1,alice@demo.example\n", encoding="utf-8")
            (src_dir / "orders.csv").write_text("order_id,customer_id\nORD-1,CUST-1\n", encoding="utf-8")
            (msk_dir / "customers.csv").write_text("customer_id,email\nCUST-AA11BB,user_1111aaaa@example.invalid\n", encoding="utf-8")

            err_csv = io.StringIO()
            with redirect_stderr(err_csv):
                rc_csv = cli.main(["verify", "--source", str(src_dir), "--masked", str(msk_dir), "--keys", "customer_id"])
            self.assertEqual(rc_csv, 1)
            self.assertIn("FAIL:", err_csv.getvalue())
            self.assertIn("Structural failure:", err_csv.getvalue())
            self.assertIn("orders.csv", err_csv.getvalue())

            # Missing worksheet in single workbook
            wb_src = tmp_p / "wb_src.xlsx"
            wb_msk = tmp_p / "wb_msk.xlsx"
            write_xlsx_sheets(
                wb_src,
                [
                    ("Customers", ["customer_id", "email"], [{"customer_id": "CUST-1", "email": "alice@demo.example"}]),
                    ("Orders", ["order_id", "customer_id"], [{"order_id": "ORD-1", "customer_id": "CUST-1"}]),
                ],
            )
            write_xlsx_sheets(
                wb_msk,
                [("Customers", ["customer_id", "email"], [{"customer_id": "CUST-AA11BB", "email": "user_1111aaaa@example.invalid"}])],
            )
            err_wb = io.StringIO()
            with redirect_stderr(err_wb):
                rc_wb = cli.main(["verify", "--source", str(wb_src), "--masked", str(wb_msk), "--keys", "customer_id"])
            self.assertEqual(rc_wb, 1)
            self.assertIn("FAIL:", err_wb.getvalue())
            self.assertIn("Orders", err_wb.getvalue())

    def test_030b_single_file_and_single_workbook_rename_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            # Single flat-file rename
            s_csv = tmp_p / "original.csv"
            m_csv = tmp_p / "masked_output.csv"
            s_csv.write_text("customer_id,email,tier\nCUST-1,alice@demo.example,Gold\n", encoding="utf-8")
            m_csv.write_text("customer_id,email,tier\nCUST-AA11BB,user_1111aaaa@example.invalid,Gold\n", encoding="utf-8")

            out_csv = io.StringIO()
            with redirect_stdout(out_csv):
                rc_csv = cli.main(["verify", "--source", str(s_csv), "--masked", str(m_csv), "--keys", "customer_id"])
            self.assertEqual(rc_csv, 0)
            self.assertIn("PASS:", out_csv.getvalue())

            # Single multi-sheet workbook rename
            wb_orig = tmp_p / "original.xlsx"
            wb_ren = tmp_p / "original_masked.xlsx"
            write_xlsx_sheets(
                wb_orig,
                [
                    ("Customers", ["customer_id", "email"], [{"customer_id": "CUST-1", "email": "alice@demo.example"}]),
                    ("Orders", ["order_id", "customer_id"], [{"order_id": "ORD-1", "customer_id": "CUST-1"}]),
                ],
            )
            write_xlsx_sheets(
                wb_ren,
                [
                    ("Customers", ["customer_id", "email"], [{"customer_id": "CUST-AA11BB", "email": "user_1111aaaa@example.invalid"}]),
                    ("Orders", ["order_id", "customer_id"], [{"order_id": "ORD-1", "customer_id": "CUST-AA11BB"}]),
                ],
            )
            out_wb = io.StringIO()
            with redirect_stdout(out_wb):
                rc_wb = cli.main(["verify", "--source", str(wb_orig), "--masked", str(wb_ren), "--keys", "customer_id"])
            self.assertEqual(rc_wb, 0)
            self.assertIn("PASS:", out_wb.getvalue())

    def test_030b_multiple_workbooks_with_same_sheet_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src_d = tmp_p / "src"
            msk_exact = tmp_p / "msk_exact"
            msk_ren = tmp_p / "msk_ren"
            for d in (src_d, msk_exact, msk_ren):
                d.mkdir()

            write_xlsx_sheets(src_d / "wb1.xlsx", [("Sales", ["customer_id", "email"], [{"customer_id": "CUST-1", "email": "a@wb1.example"}])])
            write_xlsx_sheets(src_d / "wb2.xlsx", [("Sales", ["customer_id", "email"], [{"customer_id": "CUST-2", "email": "b@wb2.example"}])])

            # Exact workbook names match 1-to-1 -> PASS (exit 0)
            write_xlsx_sheets(msk_exact / "wb1.xlsx", [("Sales", ["customer_id", "email"], [{"customer_id": "CUST-AA11", "email": "u1@example.invalid"}])])
            write_xlsx_sheets(msk_exact / "wb2.xlsx", [("Sales", ["customer_id", "email"], [{"customer_id": "CUST-BB22", "email": "u2@example.invalid"}])])
            out_ex = io.StringIO()
            with redirect_stdout(out_ex):
                rc_ex = cli.main(["verify", "--source", str(src_d), "--masked", str(msk_exact), "--keys", "customer_id"])
            self.assertEqual(rc_ex, 0)
            self.assertIn("PASS:", out_ex.getvalue())

            # Ambiguous multi-workbook rename -> INCONCLUSIVE (exit 2, never PASS)
            write_xlsx_sheets(msk_ren / "wb1_masked.xlsx", [("Sales", ["customer_id", "email"], [{"customer_id": "CUST-AA11", "email": "u1@example.invalid"}])])
            write_xlsx_sheets(msk_ren / "wb2_masked.xlsx", [("Sales", ["customer_id", "email"], [{"customer_id": "CUST-BB22", "email": "u2@example.invalid"}])])
            err_ren = io.StringIO()
            with redirect_stderr(err_ren):
                rc_ren = cli.main(["verify", "--source", str(src_d), "--masked", str(msk_ren), "--keys", "customer_id"])
            self.assertEqual(rc_ren, 2)
            self.assertIn("INCONCLUSIVE:", err_ren.getvalue())
            self.assertIn("Ambiguous multi-workbook rename", err_ren.getvalue())

    def test_030b_row_count_mismatch_empty_truncated_and_extra_rows(self):
        src_pii = TableData(
            "customers.csv", Path("customers.csv"), "csv",
            ["customer_id", "email"],
            [
                {"customer_id": "CUST-1", "email": "a@demo.example"},
                {"customer_id": "CUST-2", "email": "b@demo.example"},
            ],
        )
        src_non_pii = TableData(
            "catalog.csv", Path("catalog.csv"), "csv",
            ["sku", "qty"],
            [{"sku": "SKU-1", "qty": "10"}, {"sku": "SKU-2", "qty": "20"}],
        )
        msk_pii_ok = TableData(
            "customers.csv", Path("customers.csv"), "csv",
            ["customer_id", "email"],
            [
                {"customer_id": "CUST-AA11", "email": "u1@example.invalid"},
                {"customer_id": "CUST-BB22", "email": "u2@example.invalid"},
            ],
        )
        cfg = MaskConfig(keys=["customer_id"])

        # 1. Zero masked rows (0 vs 2) -> FAIL
        r_zero = verify_no_leaks([src_pii], [TableData("customers.csv", Path("customers.csv"), "csv", ["customer_id", "email"], [])], config=cfg)
        self.assertEqual(r_zero.status, "fail")
        self.assertTrue(any("source has 2 row(s), masked output has 0 row(s)" in s for s in r_zero.structural_issues))

        # 2. N-1 masked rows (1 vs 2) -> FAIL
        r_short = verify_no_leaks([src_pii], [TableData("customers.csv", Path("customers.csv"), "csv", ["customer_id", "email"], [msk_pii_ok.rows[0]])], config=cfg)
        self.assertEqual(r_short.status, "fail")
        self.assertTrue(any("source has 2 row(s), masked output has 1 row(s)" in s for s in r_short.structural_issues))

        # 3. N+1 masked rows (3 vs 2) -> FAIL
        extra_rows = msk_pii_ok.rows + [{"customer_id": "CUST-CC33", "email": "injected@secret.example"}]
        r_long = verify_no_leaks([src_pii], [TableData("customers.csv", Path("customers.csv"), "csv", ["customer_id", "email"], extra_rows)], config=cfg)
        self.assertEqual(r_long.status, "fail")
        self.assertTrue(any("source has 2 row(s), masked output has 3 row(s)" in s for s in r_long.structural_issues))
        self.assertNotIn("injected@secret.example", " ".join(r_long.structural_issues))

        # 4. Non-PII table in multi-table run has extra row (3 vs 2) -> FAIL
        msk_cat_extra = TableData("catalog.csv", Path("catalog.csv"), "csv", ["sku", "qty"], src_non_pii.rows + [{"sku": "SKU-3", "qty": "30"}])
        r_nonpii = verify_no_leaks([src_pii, src_non_pii], [msk_pii_ok, msk_cat_extra], config=cfg)
        self.assertEqual(r_nonpii.status, "fail")
        self.assertTrue(any("catalog.csv" in s and "source has 2 row(s), masked output has 3 row(s)" in s for s in r_nonpii.structural_issues))

    def test_030b_missing_sensitive_and_non_sensitive_columns(self):
        src = TableData(
            "customers.csv", Path("customers.csv"), "csv",
            ["customer_id", "email", "tier"],
            [{"customer_id": "CUST-1", "email": "alice@demo.example", "tier": "Gold"}],
        )
        cfg = MaskConfig(keys=["customer_id"])

        # Remove sensitive column (email) -> FAIL
        m_no_email = TableData("customers.csv", Path("customers.csv"), "csv", ["customer_id", "tier"], [{"customer_id": "CUST-AA11", "tier": "Gold"}])
        r1 = verify_no_leaks([src], [m_no_email], config=cfg)
        self.assertEqual(r1.status, "fail")
        self.assertTrue(any("Missing column(s)" in s and "'email'" in s for s in r1.structural_issues))

        # Remove non-sensitive column (tier) -> FAIL
        m_no_tier = TableData("customers.csv", Path("customers.csv"), "csv", ["customer_id", "email"], [{"customer_id": "CUST-AA11", "email": "u1@example.invalid"}])
        r2 = verify_no_leaks([src], [m_no_tier], config=cfg)
        self.assertEqual(r2.status, "fail")
        self.assertTrue(any("Missing column(s)" in s and "'tier'" in s for s in r2.structural_issues))

    def test_030b_unexpected_masked_columns_detected(self):
        src = TableData(
            "customers.csv", Path("customers.csv"), "csv",
            ["customer_id", "email"],
            [{"customer_id": "CUST-1", "email": "alice@demo.example"}],
        )
        msk = TableData(
            "customers.csv", Path("customers.csv"), "csv",
            ["customer_id", "email", "injected_col"],
            [{"customer_id": "CUST-AA11", "email": "u1@example.invalid", "injected_col": "secret_raw_val"}],
        )
        res = verify_no_leaks([src], [msk], config=MaskConfig(keys=["customer_id"]))
        self.assertEqual(res.status, "fail")
        self.assertTrue(any("Unexpected additional column(s)" in s and "'injected_col'" in s for s in res.structural_issues))
        self.assertNotIn("secret_raw_val", " ".join(res.structural_issues))

    def test_030b_column_order_mismatch_detected(self):
        src = TableData(
            "customers.csv", Path("customers.csv"), "csv",
            ["customer_id", "email", "tier"],
            [{"customer_id": "CUST-1", "email": "alice@demo.example", "tier": "Gold"}],
        )
        msk_reordered = TableData(
            "customers.csv", Path("customers.csv"), "csv",
            ["tier", "email", "customer_id"],
            [{"tier": "Gold", "email": "u1@example.invalid", "customer_id": "CUST-AA11"}],
        )
        res = verify_no_leaks([src], [msk_reordered], config=MaskConfig(keys=["customer_id"]))
        self.assertEqual(res.status, "fail")
        self.assertTrue(any("Column order mismatch" in s for s in res.structural_issues))

    def test_030b_duplicate_columns_rejected_by_api(self):
        # Duplicate columns in source and/or masked TableData -> FAIL
        s_dup = TableData("d.csv", Path("d.csv"), "csv", ["customer_id", "email", "email"], [{"customer_id": "CUST-1", "email": "alice@demo.example"}])
        m_dup = TableData("d.csv", Path("d.csv"), "csv", ["customer_id", "email", "email"], [{"customer_id": "CUST-AA11", "email": "u1@example.invalid"}])
        res = verify_no_leaks([s_dup], [m_dup], config=MaskConfig(keys=["customer_id"]))
        self.assertEqual(res.status, "fail")
        self.assertTrue(any("Duplicate column name(s) in source" in s and "'email'" in s for s in res.structural_issues))
        self.assertTrue(any("Duplicate column name(s) in masked" in s and "'email'" in s for s in res.structural_issues))

    def test_030b_non_pii_table_structural_corruption_detected(self):
        src_pii = TableData("customers.csv", Path("customers.csv"), "csv", ["customer_id", "email"], [{"customer_id": "CUST-1", "email": "a@demo.example"}])
        msk_pii = TableData("customers.csv", Path("customers.csv"), "csv", ["customer_id", "email"], [{"customer_id": "CUST-AA11", "email": "u1@example.invalid"}])
        src_cat = TableData("catalog.csv", Path("catalog.csv"), "csv", ["sku", "qty"], [{"sku": "SKU-1", "qty": "10"}])
        cfg = MaskConfig(keys=["customer_id"])

        # Empty non-PII table -> FAIL
        msk_cat_empty = TableData("catalog.csv", Path("catalog.csv"), "csv", ["sku", "qty"], [])
        r_empty = verify_no_leaks([src_pii, src_cat], [msk_pii, msk_cat_empty], config=cfg)
        self.assertEqual(r_empty.status, "fail")
        self.assertTrue(any("catalog.csv" in s and "Row count mismatch" in s for s in r_empty.structural_issues))

        # Remove non-PII column from non-PII table -> FAIL
        msk_cat_drop = TableData("catalog.csv", Path("catalog.csv"), "csv", ["sku"], [{"sku": "SKU-1"}])
        r_drop = verify_no_leaks([src_pii, src_cat], [msk_pii, msk_cat_drop], config=cfg)
        self.assertEqual(r_drop.status, "fail")
        self.assertTrue(any("catalog.csv" in s and "'qty'" in s for s in r_drop.structural_issues))

    def test_030b_zero_row_source_and_masked_tables_are_not_misreported(self):
        src_empty = TableData("empty.csv", Path("empty.csv"), "csv", ["customer_id", "email"], [])
        msk_empty = TableData("empty.csv", Path("empty.csv"), "csv", ["customer_id", "email"], [])
        res = verify_no_leaks([src_empty], [msk_empty], config=MaskConfig(keys=["customer_id"]))
        # Structurally consistent (0 structural issues), yet 0 inspected values -> INCONCLUSIVE (never PASS!)
        self.assertEqual(res.structural_issues, [])
        self.assertEqual(res.leaks_found, [])
        self.assertEqual(res.status, "inconclusive")
        self.assertFalse(res.passed)
        self.assertTrue(any("Zero non-empty raw sensitive values" in w for w in res.warnings))



    # ------------------------------------------------------------------
    # v0.3.0-B.2.1 Pseudonym-Aware, Preserve-Domain & Keep-Column Verification Tests
    # ------------------------------------------------------------------
    def test_030b21_inrun_pseudonym_suppression_cas5_passes_and_catches_genuine_leaks(self):
        # Case A & B & C: company='Tech' + company='Acme Corp' with salt='cas-5' -> 'Harborline Tech'
        src = TableData(
            "cas.csv", Path("cas.csv"), "csv",
            ["customer_id", "company", "agent_notes"],
            [
                {"customer_id": "CUST-1", "company": "Tech", "agent_notes": "Partner Acme Corp met Tech."},
                {"customer_id": "CUST-2", "company": "Acme Corp", "agent_notes": "Harborline contact for Acme Corp."},
            ],
        )
        cfg = MaskConfig(salt="cas-5", keys=["customer_id"])
        res = MaskingEngine(cfg).process_tables([src])
        m_tech = res.masked_tables[0].rows[0]["company"]
        m_acme = res.masked_tables[0].rows[1]["company"]
        self.assertEqual(m_acme, "Harborline Tech")
        self.assertNotEqual(m_tech, "Tech")

        # Case A: In-run verification PASSES when 'Tech' appears only inside legitimate 'Harborline Tech'
        self.assertEqual(res.leak_check.status, "pass")
        self.assertTrue(res.leak_check.passed)
        self.assertEqual(res.leak_check.leaks_found, [])

        known_p = list(res.vault["reverse_map"].keys())

        # Case B: Genuine raw leak 'Tech approved the invoice.' -> FAIL even with known_pseudonyms
        m_case_b = TableData(
            "cas.csv", Path("cas.csv"), "csv",
            list(src.columns),
            [
                dict(res.masked_tables[0].rows[0], agent_notes="Tech approved the invoice."),
                dict(res.masked_tables[0].rows[1]),
            ],
        )
        lc_b = verify_no_leaks([src], [m_case_b], config=cfg, known_pseudonyms=known_p)
        self.assertEqual(lc_b.status, "fail")
        self.assertGreaterEqual(len(lc_b.leaks_found), 1)
        self.assertNotIn("Tech", json.dumps(lc_b.leaks_found))

        # Case C: Legitimate pseudonym AND genuine leak in the SAME cell -> FAIL
        m_case_c = TableData(
            "cas.csv", Path("cas.csv"), "csv",
            list(src.columns),
            [
                dict(res.masked_tables[0].rows[0], agent_notes="Harborline Tech was contacted. Tech approved the invoice."),
                dict(res.masked_tables[0].rows[1]),
            ],
        )
        lc_c = verify_no_leaks([src], [m_case_c], config=cfg, known_pseudonyms=known_p)
        self.assertEqual(lc_c.status, "fail")
        self.assertEqual(lc_c.leaks_found[0]["column"], "agent_notes")

    def test_030b21_multiple_pseudonyms_partial_overlap_and_overlapping_raw_entities(self):
        # Cases D, E, F: Multiple pseudonyms, partial overlap, and overlapping raw candidates
        # ('Northstar Group' + 'Group Holdings Ltd' with pseudonym 'Northstar Group Holdings')
        src = TableData(
            "overlap.csv", Path("overlap.csv"), "csv",
            ["customer_id", "company", "full_name", "agent_notes"],
            [
                {"customer_id": "CUST-1", "company": "Tech", "full_name": "Maya", "agent_notes": "Note 1"},
                {"customer_id": "CUST-2", "company": "Northstar Group", "full_name": "Alice Mercer", "agent_notes": "Note 2"},
                {"customer_id": "CUST-3", "company": "Group Holdings Ltd", "full_name": "Bob Novak", "agent_notes": "Note 3"},
            ],
        )
        cfg = MaskConfig(keys=["customer_id"])
        known_p = [
            "CUST-AA1111", "CUST-BB2222", "CUST-CC3333",
            "Harborline Tech", "Silverpine Tech", "Northstar Group Holdings",
            "Maya Mehta", "Owen Keller", "Nora Silva",
        ]

        # Case D1: Multiple valid generated pseudonyms containing raw tokens -> PASS
        msk_d_clean = TableData(
            "overlap.csv", Path("overlap.csv"), "csv",
            list(src.columns),
            [
                {"customer_id": "CUST-AA1111", "company": "Harborline Tech", "full_name": "Maya Mehta", "agent_notes": "Harborline Tech and Silverpine Tech met Maya Mehta."},
                {"customer_id": "CUST-BB2222", "company": "Northstar Group Holdings", "full_name": "Owen Keller", "agent_notes": "Reviewed Northstar Group Holdings account."},
                {"customer_id": "CUST-CC3333", "company": "Silverpine Tech", "full_name": "Nora Silva", "agent_notes": "All clear."},
            ],
        )
        lc_d1 = verify_no_leaks([src], [msk_d_clean], config=cfg, known_pseudonyms=known_p)
        self.assertEqual(lc_d1.status, "pass")

        # Case D2: Multiple pseudonyms PLUS genuine standalone leak 'Maya' -> FAIL
        msk_d_leak = TableData(
            "overlap.csv", Path("overlap.csv"), "csv",
            list(src.columns),
            [
                dict(msk_d_clean.rows[0], agent_notes="Harborline Tech and Silverpine Tech met Maya."),
                dict(msk_d_clean.rows[1]),
                dict(msk_d_clean.rows[2]),
            ],
        )
        lc_d2 = verify_no_leaks([src], [msk_d_leak], config=cfg, known_pseudonyms=known_p)
        self.assertEqual(lc_d2.status, "fail")

        # Case E: Partial overlap - raw entity starts inside pseudonym and extends past it -> FAIL
        src_partial = TableData(
            "part.csv", Path("part.csv"), "csv",
            ["customer_id", "company", "agent_notes"],
            [
                {"customer_id": "CUST-1", "company": "Tech Corp", "agent_notes": "Ref"},
                {"customer_id": "CUST-2", "company": "Beta Inc", "agent_notes": "Ref"},
            ],
        )
        msk_partial = TableData(
            "part.csv", Path("part.csv"), "csv",
            ["customer_id", "company", "agent_notes"],
            [
                {"customer_id": "CUST-AA1111", "company": "Harborline Tech", "agent_notes": "Harborline Tech Corp billed."},
                {"customer_id": "CUST-BB2222", "company": "Silverpine Labs", "agent_notes": "Clean."},
            ],
        )
        lc_e = verify_no_leaks(
            [src_partial], [msk_partial],
            config=MaskConfig(keys=["customer_id"]),
            known_pseudonyms=["CUST-AA1111", "CUST-BB2222", "Harborline Tech", "Silverpine Labs"],
        )
        self.assertEqual(lc_e.status, "fail")

        # Case F: Overlapping raw entities ('Northstar Group' + 'Group Holdings Ltd') vs
        # known pseudonym 'Northstar Group Holdings' in cell 'Northstar Group Holdings Ltd' -> FAIL!
        msk_f = TableData(
            "overlap.csv", Path("overlap.csv"), "csv",
            list(src.columns),
            [
                dict(msk_d_clean.rows[0]),
                dict(msk_d_clean.rows[1], agent_notes="Northstar Group Holdings Ltd"),
                dict(msk_d_clean.rows[2]),
            ],
        )
        lc_f = verify_no_leaks([src], [msk_f], config=cfg, known_pseudonyms=known_p)
        self.assertEqual(lc_f.status, "fail")
        self.assertEqual(lc_f.leaks_found[0]["row"], "2")
        self.assertEqual(lc_f.leaks_found[0]["column"], "agent_notes")

    def test_030b21_pseudonym_case_sensitivity_and_phase_a1_single_token_policy(self):
        # Case G: Exact case-sensitive pseudonym matching + Phase A.1 single-token policy
        src = TableData(
            "caseg.csv", Path("caseg.csv"), "csv",
            ["customer_id", "company", "agent_notes"],
            [
                {"customer_id": "CUST-1", "company": "Tech", "agent_notes": "Ref"},
                {"customer_id": "CUST-2", "company": "Line Tech", "agent_notes": "Ref"},
            ],
        )
        cfg = MaskConfig(keys=["customer_id"])
        known_p = ["CUST-AA1111", "CUST-BB2222", "Harborline Tech", "Harborline Line Tech"]

        # 1. Exact 'Harborline Tech' + lowercase prose 'tech' -> PASS
        msk_ok = TableData(
            "caseg.csv", Path("caseg.csv"), "csv",
            list(src.columns),
            [
                {"customer_id": "CUST-AA1111", "company": "Harborline Tech", "agent_notes": "Harborline Tech reviewed tech specs."},
                {"customer_id": "CUST-BB2222", "company": "Harborline Line Tech", "agent_notes": "Harborline Line Tech approved."},
            ],
        )
        self.assertEqual(verify_no_leaks([src], [msk_ok], config=cfg, known_pseudonyms=known_p).status, "pass")

        # 2. Wrong-case pseudonym 'Harborline line tech' does NOT suppress multi-word raw 'Line Tech' -> FAIL
        msk_wrong_case_pseudo = TableData(
            "caseg.csv", Path("caseg.csv"), "csv",
            list(src.columns),
            [
                dict(msk_ok.rows[0]),
                dict(msk_ok.rows[1], agent_notes="Harborline line tech approved."),
            ],
        )
        self.assertEqual(
            verify_no_leaks([src], [msk_wrong_case_pseudo], config=cfg, known_pseudonyms=known_p).status,
            "fail",
        )

        # 3. Exact 'Tech' outside 'Harborline Tech' -> FAIL
        msk_exact_leak = TableData(
            "caseg.csv", Path("caseg.csv"), "csv",
            list(src.columns),
            [
                dict(msk_ok.rows[0], agent_notes="Harborline Tech met Tech today."),
                dict(msk_ok.rows[1]),
            ],
        )
        self.assertEqual(
            verify_no_leaks([src], [msk_exact_leak], config=cfg, known_pseudonyms=known_p).status,
            "fail",
        )

        # 4. 'Harborline tech' is not treated as pseudonym 'Harborline Tech', while lowercase 'tech' stays ordinary prose -> PASS
        msk_lower_prose = TableData(
            "caseg.csv", Path("caseg.csv"), "csv",
            list(src.columns),
            [
                dict(msk_ok.rows[0], agent_notes="Harborline tech reviewed specs."),
                dict(msk_ok.rows[1]),
            ],
        )
        self.assertEqual(
            verify_no_leaks([src], [msk_lower_prose], config=cfg, known_pseudonyms=known_p).status,
            "pass",
        )

    def test_030b21_cli_verify_with_matching_missing_malformed_and_inconsistent_vault(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src_csv = tmp_p / "cas.csv"
            out_dir = tmp_p / "masked"
            vault_p = tmp_p / "vault.json"
            src_csv.write_text(
                "customer_id,company,agent_notes\n"
                "CUST-1,Tech,Partner Acme Corp met Tech.\n"
                "CUST-2,Acme Corp,Harborline contact for Acme Corp.\n",
                encoding="utf-8",
            )

            # Mask with salt='cas-5' -> in-run verification PASSES (exit 0) and writes matching vault
            out_m = io.StringIO()
            with redirect_stdout(out_m):
                rc_m = cli.main(
                    [
                        "mask", str(src_csv),
                        "--keys", "customer_id",
                        "--salt", "cas-5",
                        "--out", str(out_dir),
                        "--vault", str(vault_p),
                    ]
                )
            self.assertEqual(rc_m, 0)
            self.assertIn("PASS", out_m.getvalue())
            masked_csv = out_dir / "cas.csv"

            # 1. Standalone CLI verify WITH matching vault -> PASS (exit 0)
            out_v1, err_v1 = io.StringIO(), io.StringIO()
            with redirect_stdout(out_v1), redirect_stderr(err_v1):
                rc_v1 = cli.main(
                    ["verify", "--source", str(src_csv), "--masked", str(masked_csv), "--keys", "customer_id", "--vault", str(vault_p)]
                )
            self.assertEqual(rc_v1, 0)
            self.assertIn("PASS:", out_v1.getvalue())

            # 2. Standalone CLI verify WITHOUT vault -> does NOT globally suppress raw values (still FAIL, exit 1)
            out_v2, err_v2 = io.StringIO(), io.StringIO()
            with redirect_stdout(out_v2), redirect_stderr(err_v2):
                rc_v2 = cli.main(
                    ["verify", "--source", str(src_csv), "--masked", str(masked_csv), "--keys", "customer_id"]
                )
            self.assertEqual(rc_v2, 1)
            self.assertIn("FAIL:", err_v2.getvalue())

            # 3. Malformed vaults (broken JSON, missing fields, wrong types, nonexistent file) -> never PASS!
            #    Use a clean non-colliding dataset so any vault error produces INCONCLUSIVE (exit 2) cleanly.
            clean_src = tmp_p / "clean.csv"
            clean_out = tmp_p / "clean_masked"
            clean_vault = tmp_p / "clean_vault.json"
            secret_name = "CONFIDENTIAL_VAULT_NAME_7711"
            clean_src.write_text(
                f"customer_id,full_name,email\nCUST-10,{secret_name},clean10@demo.example\n",
                encoding="utf-8",
            )
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    cli.main(["mask", str(clean_src), "--keys", "customer_id", "--salt", "clean-s1", "--out", str(clean_out), "--vault", str(clean_vault)]),
                    0,
                )
            clean_msk = clean_out / "clean.csv"

            malformed_vaults = [
                ("missing_file", tmp_p / "does_not_exist.json", None),
                ("invalid_json", tmp_p / "bad.json", "{not valid json"),
                ("not_object", tmp_p / "list.json", '["not", "a", "dict"]'),
                ("missing_fields", tmp_p / "missing.json", json.dumps({"version": "1.0", "reverse_map": {}})),
                ("bad_version", tmp_p / "badver.json", json.dumps({"version": "9.9", "salt_fingerprint": "abc", "keys": ["customer_id"], "reverse_map": {}})),
                ("bad_rm_type", tmp_p / "badrm.json", json.dumps({"version": "1.0", "salt_fingerprint": "abc", "keys": ["customer_id"], "reverse_map": ["x"]})),
                ("identity_map", tmp_p / "ident.json", json.dumps({"version": "1.0", "salt_fingerprint": "abc", "keys": ["customer_id"], "reverse_map": {secret_name: secret_name}})),
            ]
            for lbl, vp, body in malformed_vaults:
                if body is not None:
                    vp.write_text(body, encoding="utf-8")
                o_b, e_b = io.StringIO(), io.StringIO()
                with redirect_stdout(o_b), redirect_stderr(e_b):
                    rc_bad = cli.main(
                        ["verify", "--source", str(clean_src), "--masked", str(clean_msk), "--keys", "customer_id", "--vault", str(vp)]
                    )
                self.assertEqual(rc_bad, 2, msg=f"malformed vault case {lbl}")
                self.assertIn("INCONCLUSIVE:", e_b.getvalue())
                self.assertNotIn("PASS", o_b.getvalue())
                self.assertNotIn(secret_name, e_b.getvalue())

            # 4. Inconsistent vaults:
            #    (a) Wrong salt vault (generated on same source with a different salt) -> INCONCLUSIVE (exit 2)
            wrong_salt_out = tmp_p / "wrong_salt_out"
            wrong_salt_vault = tmp_p / "wrong_salt_vault.json"
            with redirect_stdout(io.StringIO()):
                cli.main(["mask", str(clean_src), "--keys", "customer_id", "--salt", "DIFFERENT-SALT-99", "--out", str(wrong_salt_out), "--vault", str(wrong_salt_vault)])
            o_ws, e_ws = io.StringIO(), io.StringIO()
            with redirect_stdout(o_ws), redirect_stderr(e_ws):
                rc_ws = cli.main(
                    ["verify", "--source", str(clean_src), "--masked", str(clean_msk), "--keys", "customer_id", "--vault", str(wrong_salt_vault)]
                )
            self.assertEqual(rc_ws, 2)
            self.assertIn("INCONCLUSIVE:", e_ws.getvalue())
            self.assertIn("inconsistent with masked output", e_ws.getvalue())
            self.assertNotIn(secret_name, e_ws.getvalue())

            #    (b) Wrong dataset vault (vault from cas.csv used on clean.csv) -> INCONCLUSIVE (exit 2)
            o_wd, e_wd = io.StringIO(), io.StringIO()
            with redirect_stdout(o_wd), redirect_stderr(e_wd):
                rc_wd = cli.main(
                    ["verify", "--source", str(clean_src), "--masked", str(clean_msk), "--keys", "customer_id", "--vault", str(vault_p)]
                )
            self.assertEqual(rc_wd, 2)
            self.assertIn("INCONCLUSIVE:", e_wd.getvalue())
            self.assertNotIn(secret_name, e_wd.getvalue())

            #    (c) Mismatched keys in vault -> INCONCLUSIVE (exit 2)
            bad_keys_v = json.loads(clean_vault.read_text(encoding="utf-8"))
            bad_keys_v["keys"] = ["other_key"]
            bad_keys_vp = tmp_p / "bad_keys_vault.json"
            bad_keys_vp.write_text(json.dumps(bad_keys_v), encoding="utf-8")
            o_wk, e_wk = io.StringIO(), io.StringIO()
            with redirect_stdout(o_wk), redirect_stderr(e_wk):
                rc_wk = cli.main(
                    ["verify", "--source", str(clean_src), "--masked", str(clean_msk), "--keys", "customer_id", "--vault", str(bad_keys_vp)]
                )
            self.assertEqual(rc_wk, 2)
            self.assertIn("INCONCLUSIVE:", e_wk.getvalue())
            self.assertIn("vault 'keys' do not match", e_wk.getvalue())

            #    (d) Forged vault whitelisting a raw sensitive value as a pseudonym -> INCONCLUSIVE / FAIL (never PASS!)
            forged_v = json.loads(clean_vault.read_text(encoding="utf-8"))
            forged_v["reverse_map"][secret_name] = "SomeOtherRawValue"
            forged_vp = tmp_p / "forged_vault.json"
            forged_vp.write_text(json.dumps(forged_v), encoding="utf-8")
            o_fg, e_fg = io.StringIO(), io.StringIO()
            with redirect_stdout(o_fg), redirect_stderr(e_fg):
                rc_fg = cli.main(
                    ["verify", "--source", str(clean_src), "--masked", str(clean_msk), "--keys", "customer_id", "--vault", str(forged_vp)]
                )
            self.assertEqual(rc_fg, 2)
            self.assertIn("INCONCLUSIVE:", e_fg.getvalue())
            self.assertNotIn(secret_name, e_fg.getvalue())

    def test_030b21_preserve_domain_positive_and_negative_cases(self):
        src = TableData(
            "dom.csv", Path("dom.csv"), "csv",
            ["customer_id", "email", "company", "agent_notes"],
            [
                {
                    "customer_id": "CUST-1",
                    "email": "alice.mercer@northwind.example",
                    "company": "northwind",
                    "agent_notes": "Contact northwind via alice.mercer@northwind.example.",
                }
            ],
        )

        # 1. preserve_domain=True: properly masked output returns PASS (domain 'northwind' suppressed ONLY in email col)
        cfg_pd = MaskConfig(salt="pd-salt", keys=["customer_id"], preserve_domain=True)
        res_pd = MaskingEngine(cfg_pd).process_tables([src])
        m_row = res_pd.masked_tables[0].rows[0]
        self.assertTrue(m_row["email"].endswith("@northwind.example"))
        self.assertNotIn("alice.mercer", m_row["email"])
        self.assertEqual(res_pd.leak_check.status, "pass")
        self.assertTrue(res_pd.leak_check.passed)

        # Standalone verify_no_leaks with preserve_domain=True and known_pseudonyms also returns PASS
        lc_pd = verify_no_leaks(
            [src], res_pd.masked_tables, config=cfg_pd, known_pseudonyms=res_pd.vault["reverse_map"].keys()
        )
        self.assertEqual(lc_pd.status, "pass")

        # 2. Complete raw email still detected -> FAIL
        m_full_email = TableData(
            "dom.csv", Path("dom.csv"), "csv", list(src.columns),
            [dict(m_row, email="alice.mercer@northwind.example")],
        )
        self.assertEqual(verify_no_leaks([src], [m_full_email], config=cfg_pd).status, "fail")

        # 3. Raw email local-part leakage (with preserved OR replaced domain) -> FAIL
        for leaked_email in (
            "alice.mercer@example.invalid",
            "ALICE.MERCER@northwind.example",
            "alice.mercer_1@northwind.example",
        ):
            m_loc = TableData(
                "dom.csv", Path("dom.csv"), "csv", list(src.columns),
                [dict(m_row, email=leaked_email)],
            )
            lc_loc = verify_no_leaks([src], [m_loc], config=cfg_pd)
            self.assertEqual(lc_loc.status, "fail", msg=f"Missed raw local part in {leaked_email!r}")
            self.assertNotIn("alice.mercer", json.dumps(lc_loc.leaks_found))

        # 4. Raw company 'northwind' appearing OUTSIDE preserved email domain (company col or agent_notes) -> FAIL
        m_comp_leak = TableData(
            "dom.csv", Path("dom.csv"), "csv", list(src.columns),
            [dict(m_row, company="northwind")],
        )
        self.assertEqual(verify_no_leaks([src], [m_comp_leak], config=cfg_pd).status, "fail")

        m_notes_leak = TableData(
            "dom.csv", Path("dom.csv"), "csv", list(src.columns),
            [dict(m_row, agent_notes="Called northwind support desk.")],
        )
        self.assertEqual(verify_no_leaks([src], [m_notes_leak], config=cfg_pd).status, "fail")

        # 5. preserve_domain=False remains strict: '@northwind.example' fails when company='northwind'
        cfg_strict = MaskConfig(salt="pd-salt", keys=["customer_id"], preserve_domain=False)
        lc_strict = verify_no_leaks([src], res_pd.masked_tables, config=cfg_strict)
        self.assertEqual(lc_strict.status, "fail")

        # 6. Raw local part 'user@northwind.example' masked to 'user_<8hex>@northwind.example' must NOT false-fail
        src_user = TableData(
            "u.csv", Path("u.csv"), "csv",
            ["customer_id", "email"],
            [{"customer_id": "CUST-1", "email": "user@northwind.example"}],
        )
        res_user = MaskingEngine(cfg_pd).process_tables([src_user])
        self.assertEqual(res_user.leak_check.status, "pass")

    def test_030b21_explicit_keep_columns_no_false_fail_and_independent_plans(self):
        src = TableData(
            "regions.csv", Path("regions.csv"), "csv",
            ["customer_id", "company", "region", "agent_notes"],
            [
                {"customer_id": "CUST-1", "company": "West", "region": "West", "agent_notes": "Partner West account."},
                {"customer_id": "CUST-2", "company": "Northstar", "region": "East", "agent_notes": "Clean note."},
            ],
        )
        cfg = MaskConfig(salt="keep-salt", keys=["customer_id"], keep_columns=["region"])
        res = MaskingEngine(cfg).process_tables([src])
        rows = res.masked_tables[0].rows

        # 1. company='West' and kept region='West' returns PASS when transformed fields are masked
        self.assertEqual(rows[0]["region"], "West")
        self.assertNotEqual(rows[0]["company"], "West")
        self.assertNotIn("West", rows[0]["agent_notes"])
        self.assertEqual(res.leak_check.status, "pass")
        self.assertTrue(res.leak_check.passed)

        # 2. Genuine raw leak in a pseudonymized column ('company') still returns FAIL
        m_pseudo_leak = TableData(
            "regions.csv", Path("regions.csv"), "csv", list(src.columns),
            [dict(rows[0], company="West"), dict(rows[1])],
        )
        self.assertEqual(verify_no_leaks([src], [m_pseudo_leak], config=cfg).status, "fail")

        # 3. Genuine raw leak in a scrubbed free-text column ('agent_notes') still returns FAIL
        m_scrub_leak = TableData(
            "regions.csv", Path("regions.csv"), "csv", list(src.columns),
            [dict(rows[0], agent_notes="Partner West account."), dict(rows[1])],
        )
        self.assertEqual(verify_no_leaks([src], [m_scrub_leak], config=cfg).status, "fail")

        # 4. Kept column does not suppress matches in other columns (e.g., raw company in 'company' of row 2)
        m_other_leak = TableData(
            "regions.csv", Path("regions.csv"), "csv", list(src.columns),
            [dict(rows[0]), dict(rows[1], company="Northstar")],
        )
        self.assertEqual(verify_no_leaks([src], [m_other_leak], config=cfg).status, "fail")

        # 5. Multiple tables with different column plans behave independently:
        #    t1 keeps 'region'; t2 pseudonymizes 'region' -> t1 passes on 'West', t2 FAILS if 'West' leaks in 'region'!
        t1_src = TableData("t1.csv", Path("t1.csv"), "csv", ["customer_id", "company", "region"], [{"customer_id": "CUST-1", "company": "West", "region": "West"}])
        t2_src = TableData("t2.csv", Path("t2.csv"), "csv", ["customer_id", "region"], [{"customer_id": "CUST-1", "region": "West"}])
        t1_msk = TableData("t1.csv", Path("t1.csv"), "csv", ["customer_id", "company", "region"], [{"customer_id": "CUST-AA1111", "company": "Silverpine Labs", "region": "West"}])
        t2_msk_clean = TableData("t2.csv", Path("t2.csv"), "csv", ["customer_id", "region"], [{"customer_id": "CUST-AA1111", "region": "MASK_12345678"}])
        t2_msk_leak = TableData("t2.csv", Path("t2.csv"), "csv", ["customer_id", "region"], [{"customer_id": "CUST-AA1111", "region": "West"}])

        custom_plans = {
            "t1.csv": {
                "customer_id": ("pseudonymize", "key"),
                "company": ("pseudonymize", "company"),
                "region": ("keep", "explicit_keep"),
            },
            "t2.csv": {
                "customer_id": ("pseudonymize", "key"),
                "region": ("pseudonymize", "generic"),
            },
        }
        lc_indep_ok = verify_no_leaks([t1_src, t2_src], [t1_msk, t2_msk_clean], plans=custom_plans)
        self.assertEqual(lc_indep_ok.status, "pass")

        lc_indep_fail = verify_no_leaks([t1_src, t2_src], [t1_msk, t2_msk_leak], plans=custom_plans)
        self.assertEqual(lc_indep_fail.status, "fail")
        self.assertEqual(lc_indep_fail.leaks_found[0]["table"], "t2.csv")
        self.assertEqual(lc_indep_fail.leaks_found[0]["column"], "region")



    # ------------------------------------------------------------------
    # v0.3.0 Full-Span Pseudonym Collision False-PASS Fix Tests
    # ------------------------------------------------------------------
    def test_030_pseudonym_full_span_collision_case_and_whitespace_retried_and_fail_closed(self):
        # A. Case-insensitive and flexible-whitespace full-span collisions during masking:
        #    - salt='self-ng-39' maps 'northstar group' -> 'Northstar Group' on attempt 0
        #    - salt='ng-14' maps 'Acme Corp' -> 'Northstar Group' on attempt 0
        #    Both must deterministically retry to a non-colliding pseudonym and never produce a false PASS.
        src_self = TableData(
            "self_col.csv", Path("self_col.csv"), "csv",
            ["customer_id", "company", "agent_notes"],
            [
                {
                    "customer_id": "CUST-1",
                    "company": "northstar group",
                    "agent_notes": "Follow up with northstar group today.",
                }
            ],
        )
        res_self = MaskingEngine(MaskConfig(salt="self-ng-39", keys=["customer_id"])).process_tables([src_self])
        m_comp_self = res_self.masked_tables[0].rows[0]["company"]
        self.assertNotEqual(m_comp_self.lower(), "northstar group")
        self.assertEqual(res_self.leak_check.status, "pass")
        self.assertIn(m_comp_self, res_self.masked_tables[0].rows[0]["agent_notes"])
        # Confirm determinism across repeated runs (no random fallback)
        res_self_repeat = MaskingEngine(MaskConfig(salt="self-ng-39", keys=["customer_id"])).process_tables([src_self])
        self.assertEqual(res_self.masked_tables[0].rows, res_self_repeat.masked_tables[0].rows)

        # Cross-entity collision with extra internal whitespace ('northstar  group')
        src_cross = TableData(
            "cross_col.csv", Path("cross_col.csv"), "csv",
            ["customer_id", "company", "agent_notes"],
            [
                {"customer_id": "CUST-1", "company": "northstar  group", "agent_notes": "Partner Acme Corp met northstar  group."},
                {"customer_id": "CUST-2", "company": "Acme Corp", "agent_notes": "Contact Acme Corp."},
            ],
        )
        res_cross = MaskingEngine(MaskConfig(salt="ng-14", keys=["customer_id"])).process_tables([src_cross])
        m_acme = res_cross.masked_tables[0].rows[1]["company"]
        self.assertNotEqual(m_acme.lower(), "northstar group")
        self.assertEqual(res_cross.leak_check.status, "pass")

        # Direct pseudonymize() call (without process_tables) also rejects case-variant self-collision
        direct_eng = MaskingEngine(MaskConfig(salt="self-ng-39", keys=["customer_id"]))
        direct_masked = direct_eng.pseudonymize("company", "northstar group")
        self.assertNotEqual(direct_masked.lower(), "northstar group")

        # Fail-closed when no non-colliding deterministic candidate can be generated
        class AlwaysCollidingEngine(MaskingEngine):
            def _candidate_collides_with_forbidden(self, candidate: str, raw: str) -> bool:
                return True

        fail_eng = AlwaysCollidingEngine(MaskConfig(salt="self-ng-39", keys=["customer_id"]))
        with self.assertRaises(RuntimeError) as ctx_fc:
            fail_eng.pseudonymize("company", "northstar group")
        self.assertNotIn("northstar group", str(ctx_fc.exception).lower())

    def test_030_direct_verify_rejects_full_span_colliding_known_pseudonym(self):
        # B. Direct verify_no_leaks() must NEVER suppress a full-span raw-value match
        #    merely because a case or whitespace variant is listed in known_pseudonyms.
        src = TableData(
            "direct_col.csv", Path("direct_col.csv"), "csv",
            ["customer_id", "company", "agent_notes"],
            [
                {"customer_id": "CUST-1", "company": "northstar group", "agent_notes": "Reviewed northstar group."},
                {"customer_id": "CUST-2", "company": "Acme Corp", "agent_notes": "Reviewed Acme Corp."},
            ],
        )
        cfg = MaskConfig(keys=["customer_id"])

        # Case-variant full-span collision in structured column and free text -> FAIL
        msk_case = TableData(
            "direct_col.csv", Path("direct_col.csv"), "csv",
            list(src.columns),
            [
                {"customer_id": "CUST-AA1111", "company": "Ironwood Systems", "agent_notes": "Reviewed Ironwood Systems."},
                {"customer_id": "CUST-BB2222", "company": "Northstar Group", "agent_notes": "Reviewed Northstar Group."},
            ],
        )
        lc_case = verify_no_leaks(
            [src], [msk_case],
            config=cfg,
            known_pseudonyms=["CUST-AA1111", "CUST-BB2222", "Ironwood Systems", "Northstar Group"],
        )
        self.assertEqual(lc_case.status, "fail")
        self.assertFalse(lc_case.passed)
        self.assertGreaterEqual(len(lc_case.leaks_found), 1)
        self.assertTrue(any("collide full-span" in w for w in lc_case.warnings))
        self.assertNotIn("northstar", json.dumps(lc_case.leaks_found).lower())
        self.assertNotIn("northstar", " ".join(lc_case.warnings).lower())

        # Whitespace-variant full-span collision ('Northstar  Group') -> FAIL
        msk_ws = TableData(
            "direct_col.csv", Path("direct_col.csv"), "csv",
            list(src.columns),
            [
                {"customer_id": "CUST-AA1111", "company": "Ironwood Systems", "agent_notes": "Reviewed Ironwood Systems."},
                {"customer_id": "CUST-BB2222", "company": "Northstar  Group", "agent_notes": "Reviewed Northstar  Group."},
            ],
        )
        lc_ws = verify_no_leaks(
            [src], [msk_ws],
            config=cfg,
            known_pseudonyms=["CUST-AA1111", "CUST-BB2222", "Ironwood Systems", "Northstar  Group"],
        )
        self.assertEqual(lc_ws.status, "fail")
        self.assertFalse(lc_ws.passed)

        # Even if masked output is clean, passing a full-span colliding known_pseudonym
        # must fail closed (INCONCLUSIVE, never silent PASS)
        msk_clean = TableData(
            "direct_col.csv", Path("direct_col.csv"), "csv",
            list(src.columns),
            [
                {"customer_id": "CUST-AA1111", "company": "Ironwood Systems", "agent_notes": "Reviewed Ironwood Systems."},
                {"customer_id": "CUST-BB2222", "company": "Silverpine Labs", "agent_notes": "Reviewed Silverpine Labs."},
            ],
        )
        lc_unused = verify_no_leaks(
            [src], [msk_clean],
            config=cfg,
            known_pseudonyms=["CUST-AA1111", "CUST-BB2222", "Ironwood Systems", "Silverpine Labs", "Northstar Group"],
        )
        self.assertEqual(lc_unused.status, "inconclusive")
        self.assertFalse(lc_unused.passed)

    def test_030_cli_verify_vault_rejects_full_span_pseudonym_collision(self):
        # C. Standalone CLI `verify --vault` must not produce a false PASS when a vault
        #    maps a case/whitespace variant ('Northstar Group') of raw 'northstar group'.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src_csv = tmp_p / "src.csv"
            msk_csv = tmp_p / "msk.csv"
            vault_p = tmp_p / "vault.json"

            # Subcase 1: self-collision vault ('Northstar Group': 'northstar group')
            src_csv.write_text(
                "customer_id,company,agent_notes\n"
                "CUST-1,northstar group,Partner northstar group called.\n",
                encoding="utf-8",
            )
            msk_csv.write_text(
                "customer_id,company,agent_notes\n"
                "CUST-AA1111,Northstar Group,Partner Northstar Group called.\n",
                encoding="utf-8",
            )
            vault_p.write_text(
                json.dumps(
                    {
                        "version": "1.0",
                        "salt_fingerprint": "abcdef123456",
                        "keys": ["customer_id"],
                        "reverse_map": {
                            "CUST-AA1111": "CUST-1",
                            "Northstar Group": "northstar group",
                        },
                    }
                ),
                encoding="utf-8",
            )
            out1, err1 = io.StringIO(), io.StringIO()
            with redirect_stdout(out1), redirect_stderr(err1):
                rc1 = cli.main(
                    ["verify", "--source", str(src_csv), "--masked", str(msk_csv), "--keys", "customer_id", "--vault", str(vault_p)]
                )
            self.assertEqual(rc1, 1)
            self.assertEqual(out1.getvalue(), "")
            self.assertIn("FAIL:", err1.getvalue())
            self.assertIn("collide directly with raw source sensitive values", err1.getvalue())
            self.assertNotIn("northstar", err1.getvalue().lower())

            # Subcase 2: cross-entity vault ('Northstar Group': 'Acme Corp' while 'northstar  group' is in source)
            src_csv2 = tmp_p / "src2.csv"
            msk_csv2 = tmp_p / "msk2.csv"
            vault_p2 = tmp_p / "vault2.json"
            src_csv2.write_text(
                "customer_id,company\n"
                "CUST-1,northstar  group\n"
                "CUST-2,Acme Corp\n",
                encoding="utf-8",
            )
            msk_csv2.write_text(
                "customer_id,company\n"
                "CUST-AA1111,Ironwood Systems\n"
                "CUST-BB2222,Northstar Group\n",
                encoding="utf-8",
            )
            vault_p2.write_text(
                json.dumps(
                    {
                        "version": "1.0",
                        "salt_fingerprint": "abcdef123456",
                        "keys": ["customer_id"],
                        "reverse_map": {
                            "CUST-AA1111": "CUST-1",
                            "CUST-BB2222": "CUST-2",
                            "Ironwood Systems": "northstar  group",
                            "Northstar Group": "Acme Corp",
                        },
                    }
                ),
                encoding="utf-8",
            )
            out2, err2 = io.StringIO(), io.StringIO()
            with redirect_stdout(out2), redirect_stderr(err2):
                rc2 = cli.main(
                    ["verify", "--source", str(src_csv2), "--masked", str(msk_csv2), "--keys", "customer_id", "--vault", str(vault_p2)]
                )
            self.assertEqual(rc2, 1)
            self.assertIn("FAIL:", err2.getvalue())
            self.assertNotIn("northstar", err2.getvalue().lower())

    def test_030_partial_overlaps_overlapping_raws_and_single_token_preserved(self):
        # D, E, F: Legitimate partial overlap ('Tech' inside 'Harborline Tech'),
        # overlapping raw detection ('Northstar Group' + 'Group Holdings Ltd' in 'Northstar Group Holdings Ltd'),
        # and single-token case-sensitive policy ('Tech' vs lowercase 'tech', 'Mark' vs 'mark') remain intact.
        src = TableData(
            "preserve.csv", Path("preserve.csv"), "csv",
            ["customer_id", "full_name", "company", "agent_notes"],
            [
                {"customer_id": "CUST-1", "full_name": "Mark", "company": "Tech", "agent_notes": "Please mark this for Acme Corp and Tech."},
                {"customer_id": "CUST-2", "full_name": "Alice Mercer", "company": "Acme Corp", "agent_notes": "Partner Acme Corp reviewed tech specs."},
                {"customer_id": "CUST-3", "full_name": "Bob Novak", "company": "Northstar Group", "agent_notes": "Clean note."},
                {"customer_id": "CUST-4", "full_name": "Clara Diaz", "company": "Group Holdings Ltd", "agent_notes": "Clean note."},
            ],
        )
        cfg = MaskConfig(salt="cas-5", keys=["customer_id"])
        res = MaskingEngine(cfg).process_tables([src])
        rows = res.masked_tables[0].rows

        # D & F: 'Acme Corp' still maps to 'Harborline Tech' (partial overlap with 'Tech' is legitimate!),
        # lowercase 'mark' and 'tech' remain untouched, and in-run verification PASSES.
        self.assertEqual(rows[1]["company"], "Harborline Tech")
        self.assertIn("Please mark this for Harborline Tech", rows[0]["agent_notes"])
        self.assertIn("Harborline Tech reviewed tech specs.", rows[1]["agent_notes"])
        self.assertEqual(res.leak_check.status, "pass")

        # E: Overlapping raw leak extending past a legitimate longer pseudonym is still caught -> FAIL
        known_p = list(res.vault["reverse_map"].keys()) + ["Northstar Group Holdings"]
        msk_overlap_leak = TableData(
            "preserve.csv", Path("preserve.csv"), "csv",
            list(src.columns),
            [
                dict(rows[0]),
                dict(rows[1]),
                dict(rows[2], agent_notes="Northstar Group Holdings Ltd"),
                dict(rows[3]),
            ],
        )
        lc_ov = verify_no_leaks([src], [msk_overlap_leak], config=cfg, known_pseudonyms=known_p)
        self.assertEqual(lc_ov.status, "fail")

        # Legitimate partial overlap inside 'Northstar Group Holdings' alone still passes
        msk_overlap_ok = TableData(
            "preserve.csv", Path("preserve.csv"), "csv",
            list(src.columns),
            [
                dict(rows[0]),
                dict(rows[1]),
                dict(rows[2], agent_notes="Northstar Group Holdings"),
                dict(rows[3]),
            ],
        )
        lc_ok = verify_no_leaks([src], [msk_overlap_ok], config=cfg, known_pseudonyms=known_p)
        self.assertEqual(lc_ok.status, "pass")


if __name__ == "__main__":
    unittest.main()
