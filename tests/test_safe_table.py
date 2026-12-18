import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime
from pathlib import Path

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
    verify_no_leaks,
)
from safe_table.io_utils import TableData, save_table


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
            self.assertIn("safe-table Anonymization Audit Report", html_content)
            self.assertIn("PASS", html_content)

            # Verify subcommand passes cleanly
            vbuf = io.StringIO()
            with redirect_stdout(vbuf):
                vrc = cli.main(["verify", "--source", str(self.examples_dir), "--masked", str(out_dir)])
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
            self.assertIn("## Cross-Table Join Integrity Proof", md_text)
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
            self.assertIn("PASS (0 leaks)", buf.getvalue())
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
            self.assertIn("PASS (0 leaks)", buf.getvalue())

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


if __name__ == "__main__":
    unittest.main()
