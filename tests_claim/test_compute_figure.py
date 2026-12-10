"""W2 compute.figure 1.0.0 (brief-gaps design WITNESS.md W2, R16a): recompute a stated figure from the cells of a table, by code.

Params {operation: sum|difference|ratio|percentage|average|count, stated: the number as written, columns: [header names],
rows?: [1-based data rows, header not counted; all rows when omitted], decimals? | significant?}. Evidence slot `table`: an
object (CSV, UTF-8, first row = header) or an observation (its response.body). No model.
- The cells are taken row by row, then column by column in the order given. difference, ratio and percentage take exactly two
  cells a, b: a - b, a / b, a / b * 100. count counts the selected cells (they need not be numbers).
- Rounding: `decimals`, else `significant` figures, else the decimals of `stated` as written. The figure matches when the
  recomputed value is within half a unit of the last stated place of `stated` (so both round-half-up and round-half-even
  writers match). detail carries both as integers scaled by 10^decimals (decimals may be negative for significant figures).
- A cell that is not a number (or is empty), an unknown column, a row out of range, a wrong cell count for a two-cell
  operation, or a division by zero: no finding, reason unreadable (W2.2).
Acceptance W2.1 (matches / differs with the value), W2.2 (non-numeric cell), W2.3 (in the tarball, witness-verify re-runs it)."""
import io
import json
import pathlib
import tempfile
import unittest

from claim_witness import methods, tarball, verify
from claim_witness.methods import ParamsError
from tests_claim import helpers as h
from tests_claim import test_keep_api as k
from tests_claim.helpers import claim, obj_item, request

MID = "compute.figure"
CSV = b"item,amount,units\nA,1.20,3\nB,2.35,5\nC,3.10,2\n"
YEARS = b"year,revenue\n2025,200\n2026,250\n"


def obj(data, name="table.csv"):
    return {"slot": "table", "kind": "object", "sha256": h.sha(data), "media_type": "text/csv", "name": name, "data": data}


def obs(data, status=200):
    return {"slot": "table", "kind": "observation", "id": "ob" * 32,
            "manifest": {"requested_url": "https://example.org/t.csv", "fetched_at": "2026-12-02T12:00:00Z", "status": status,
                         "files": [{"name": "response.body", "media_type": "text/csv"}]},
            "files": {"response.body": data}}


def run(params, table):
    return methods.run(MID, params, {"table": table})


class Registered(unittest.TestCase):
    def test_method_is_registered_mechanical_and_pure(self):
        m = methods.get(MID)
        self.assertIsNotNone(m)
        self.assertEqual((m.id, m.major, m.version), (MID, 1, "1.0.0"))
        self.assertEqual(m.slots, {"table": ("object", "observation")})
        self.assertEqual(m.findings, {"computed-matches": "positive", "computed-differs": "negative"})
        self.assertTrue(m.mechanical)
        self.assertTrue(m.pure)
        self.assertEqual(m.determinism, "pure")
        self.assertEqual(methods.LIBRARY_VERSION, "1.31.0")

    def test_params_are_checked(self):
        ok = {"operation": "sum", "stated": "6.65", "columns": ["amount"]}
        methods.get(MID).check_params(ok)
        methods.get(MID).check_params(dict(ok, rows=[1, 3], decimals=2))
        methods.get(MID).check_params(dict(ok, stated="1,234.5"))
        methods.get(MID).check_params(dict(ok, operation="percentage", stated="125%"))
        for bad in ({}, dict(ok, operation="median"), dict(ok, stated="about 6"), dict(ok, stated=""), dict(ok, columns=[]),
                    dict(ok, rows=[0]), dict(ok, decimals=2, significant=3), dict(ok, decimals=11), dict(ok, significant=0),
                    dict(ok, stated="12%"), dict(ok, extra=1), dict(ok, stated="1,23.4")):
            with self.assertRaises(ParamsError, msg=bad):
                methods.get(MID).check_params(bad)


class Compute(unittest.TestCase):
    def test_w2_1_a_sum_that_matches_at_the_stated_rounding(self):
        r = run({"operation": "sum", "stated": "6.65", "columns": ["amount"]}, obj(CSV))
        self.assertEqual(r.finding, "computed-matches")
        self.assertEqual(r.detail, {"operation": "sum", "cells": 3, "decimals": 2, "computed_scaled": 665,
                                    "stated_scaled": 665})

    def test_w2_1_a_sum_that_does_not_match_gives_the_value(self):
        r = run({"operation": "sum", "stated": "6.75", "columns": ["amount"]}, obj(CSV))
        self.assertEqual(r.finding, "computed-differs")
        self.assertEqual((r.detail["computed_scaled"], r.detail["stated_scaled"], r.detail["decimals"]), (665, 675, 2))

    def test_half_a_unit_either_way_matches_and_beyond_does_not(self):
        p = {"operation": "sum", "columns": ["amount"]}
        self.assertEqual(run(dict(p, stated="6.7"), obj(CSV)).finding, "computed-matches")  # 6.65 -> 6.7 half up
        self.assertEqual(run(dict(p, stated="6.6"), obj(CSV)).finding, "computed-matches")  # 6.65 -> 6.6 half even
        self.assertEqual(run(dict(p, stated="6.8"), obj(CSV)).finding, "computed-differs")
        self.assertEqual(run(dict(p, stated="7"), obj(CSV)).finding, "computed-matches")  # 0 decimals as written
        self.assertEqual(run(dict(p, stated="6.7", decimals=2), obj(CSV)).finding, "computed-differs")

    def test_rows_columns_and_the_other_operations(self):
        self.assertEqual(run({"operation": "sum", "stated": "4.30", "columns": ["amount"], "rows": [1, 3]}, obj(CSV)).finding,
                         "computed-matches")
        self.assertEqual(run({"operation": "average", "stated": "3.33", "columns": ["units"]}, obj(CSV)).finding,
                         "computed-matches")
        self.assertEqual(run({"operation": "count", "stated": "6", "columns": ["item", "units"]}, obj(CSV)).finding,
                         "computed-matches")
        two = {"columns": ["revenue"], "rows": [2, 1]}
        self.assertEqual(run(dict(two, operation="difference", stated="50"), obj(YEARS)).finding, "computed-matches")
        self.assertEqual(run(dict(two, operation="ratio", stated="1.25"), obj(YEARS)).finding, "computed-matches")
        self.assertEqual(run(dict(two, operation="percentage", stated="125%"), obj(YEARS)).finding, "computed-matches")
        self.assertEqual(run(dict(two, operation="percentage", stated="25%"), obj(YEARS)).finding, "computed-differs")

    def test_significant_figures_and_thousands_separators(self):
        big = b"k,v\nx,12345\ny,\"1,000\"\n"
        r = run({"operation": "sum", "stated": "13,000", "columns": ["v"], "significant": 2}, obj(big))
        self.assertEqual(r.finding, "computed-matches")
        self.assertEqual((r.detail["decimals"], r.detail["computed_scaled"], r.detail["stated_scaled"]), (-3, 13, 13))

    def test_w2_2_a_non_numeric_cell_gives_no_finding(self):
        bad = b"item,amount\nA,1.20\nB,n/a\n"
        r = run({"operation": "sum", "stated": "1.20", "columns": ["amount"]}, obj(bad))
        self.assertIsNone(r.finding)
        self.assertEqual(r.reason, "unreadable")
        self.assertEqual(r.detail, {"row": 2, "column": "amount"})
        r = run({"operation": "sum", "stated": "1.20", "columns": ["amount"]}, obj(b"item,amount\nA,1.20\nB,\n"))
        self.assertEqual((r.finding, r.reason), (None, "unreadable"))

    def test_unknown_column_row_out_of_range_wrong_count_and_zero_division(self):
        cases = [({"operation": "sum", "stated": "1", "columns": ["price"]}, CSV, {"column": "price"}),
                 ({"operation": "sum", "stated": "1", "columns": ["amount"], "rows": [4]}, CSV, {"row": 4}),
                 ({"operation": "difference", "stated": "1", "columns": ["amount"]}, CSV, {"cells": 3, "needs": 2}),
                 ({"operation": "ratio", "stated": "1", "columns": ["v"]}, b"k,v\na,5\nb,0\n", {"division": "by-zero"}),
                 ({"operation": "sum", "stated": "1", "columns": ["v"]}, b"\xff\xfe not utf-8", {"table": "not-utf-8-csv"})]
        for params, data, detail in cases:
            r = run(params, obj(data))
            self.assertEqual((r.finding, r.reason, r.detail), (None, "unreadable", detail), params)

    def test_an_observed_csv_is_read_from_its_response_body(self):
        r = run({"operation": "sum", "stated": "6.65", "columns": ["amount"]}, obs(CSV))
        self.assertEqual(r.finding, "computed-matches")
        self.assertEqual(r.vars["table"], "https://example.org/t.csv observed at 2026-12-02T12:00:00Z")
        r = run({"operation": "sum", "stated": "6.65", "columns": ["amount"]}, obs(CSV, status=404))
        self.assertEqual((r.finding, r.reason), (None, "unreachable"))

    def test_statement_names_the_figure(self):
        r = run({"operation": "sum", "stated": "6.65", "columns": ["amount"]}, obj(CSV))
        self.assertEqual(methods.render_statement(MID, True, r.vars),
                         f"The sum of 3 selected cells of {h.sha(CSV)} is 6.65 at the stated rounding.")
        self.assertEqual(methods.render_statement(MID, False, r.vars),
                         f"The sum of 3 selected cells of {h.sha(CSV)} is not 6.65 at the stated rounding.")


class TrilixHoldout(unittest.TestCase):
    """trilix's holdout on d313719 (F1 to F5): each case signed a wrong or misleading record."""

    def test_f1_a_fully_blank_line_is_not_a_data_row(self):
        t = b"item,amount\na,100\n\nb,200\n,\n"
        r = run({"operation": "count", "stated": "2", "columns": ["amount"]}, obj(t))
        self.assertEqual((r.finding, r.detail["cells"]), ("computed-matches", 2))
        self.assertEqual(run({"operation": "sum", "stated": "300", "columns": ["amount"]}, obj(t)).finding, "computed-matches")
        r = run({"operation": "sum", "stated": "200", "columns": ["amount"], "rows": [2]}, obj(t))
        self.assertEqual(r.finding, "computed-matches")  # row 2 is b: blank lines are skipped before numbering

    def test_f1_an_empty_or_missing_cell_is_unreadable_for_count_too(self):
        short = b"item,amount\na,100\nb\n"
        r = run({"operation": "count", "stated": "2", "columns": ["amount"]}, obj(short))
        self.assertEqual((r.finding, r.reason, r.detail), (None, "unreadable", {"row": 2, "column": "amount"}))
        r = run({"operation": "count", "stated": "2", "columns": ["amount"]}, obj(b"item,amount\na,100\nb, \n"))
        self.assertEqual((r.finding, r.reason, r.detail), (None, "unreadable", {"row": 2, "column": "amount"}))

    def test_f2_a_column_named_twice_in_the_header_is_unreadable(self):
        r = run({"operation": "sum", "stated": "3", "columns": ["amount"]}, obj(b"amount,amount\n1,1000\n2,2000\n"))
        self.assertEqual((r.finding, r.reason, r.detail), (None, "unreadable", {"column": "amount"}))

    def test_f3_a_repeated_row_number_is_refused(self):
        with self.assertRaises(ParamsError):
            methods.get(MID).check_params({"operation": "sum", "stated": "200", "columns": ["amount"], "rows": [1, 1]})

    def test_f4_sum_and_average_over_no_cells_give_no_finding(self):
        for op in ("sum", "average"):
            r = run({"operation": op, "stated": "0", "columns": ["amount"]}, obj(b"item,amount\n"))
            self.assertEqual((r.finding, r.reason, r.detail), (None, "unreadable", {"cells": 0}), op)
        r = run({"operation": "count", "stated": "0", "columns": ["amount"]}, obj(b"item,amount\n"))
        self.assertEqual(r.finding, "computed-matches")

    def test_f5_only_ascii_digits_are_numbers(self):
        r = run({"operation": "sum", "stated": "3", "columns": ["v"]}, obj("k,v\na,٣\n".encode()))
        self.assertEqual((r.finding, r.reason, r.detail), (None, "unreadable", {"row": 1, "column": "v"}))
        with self.assertRaises(ParamsError):
            methods.get(MID).check_params({"operation": "sum", "stated": "٣", "columns": ["v"]})


class ThroughTheApi(k.Base, unittest.TestCase):
    def body(self, stated="6.65", assertion=True):
        return request(claim(MID, {"operation": "sum", "stated": stated, "columns": ["amount"]}, assertion),
                       [obj_item("table", CSV, "text/csv", "table.csv")], "public")

    def test_supported_and_not_supported_records_cost_one_check(self):
        code, out, _ = self.s.witness_call(self.body())
        self.assertEqual(code, 200, out)
        p = h.payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["finding"], p["outcome"]), ("computed-matches", "SUPPORTED"))
        self.assertEqual(out["price"]["lines"], [{"item": "check", "credits": 1}])
        code, out, _ = self.s.witness_call(self.body(stated="6.75"))
        p = h.payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["finding"], p["outcome"], p["detail"]["computed_scaled"]), ("computed-differs", "NOT_SUPPORTED", 665))

    def test_w2_3_witness_verify_reruns_it_offline(self):
        code, out, _ = self.s.witness_call(self.body())
        self.assertEqual(code, 200, out)
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-w2-"))
        (d / "a.json").write_text(json.dumps(out))
        code, wk, _ = self.s.call("GET", "/.well-known/witness.json", key=None)
        (d / "keys.json").write_text(json.dumps(wk["key_list"]))
        (d / "m.tar.gz").write_bytes(tarball.build_methods_tarball())
        (d / "table.csv").write_bytes(CSV)
        buf = io.StringIO()
        rc = verify.main(["--envelope", str(d / "a.json"), "--keys", str(d / "keys.json"), "--methods", str(d / "m.tar.gz"),
                          "--evidence", str(d / "table.csv")], out=buf)
        text = buf.getvalue()
        self.assertEqual(rc, 0, text)
        self.assertIn("PASS method-rerun: compute.figure 1.0.0", text)
        self.assertNotIn("FAIL", text)


if __name__ == "__main__":
    unittest.main()
