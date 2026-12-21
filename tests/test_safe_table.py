import io
import json
import os
import tempfile
import unittest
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
    DEFAULT_ROUNDING,
    format_numeric,
    parse_numeric,
    verify_no_leaks,
)
from safe_table.io_utils import TableData, save_table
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
            self.assertEqual(rc_v, 2)
            self.assertIn("INCONCLUSIVE:", err.getvalue())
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
        self.assertEqual(safe_table.__version__, "0.2.2")
        pyproj = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = "0.2.2"', pyproj)
        changelog = (repo_root / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## [0.2.2]", changelog)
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


if __name__ == "__main__":
    unittest.main()
