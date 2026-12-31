"""compute.figure 1.4.0 (library 1.37.0, README decision 282): the open part of a private record never shows the figure.

`detail` is among the open fields of a private record: anybody who has the record id reads it without a key. compute.figure wrote
the recomputed and the stated number there, the caller's own column name when that column was missing, and, for `count`, the
number of cells, which is the figure (trilix's finding of 31 Dec 2026). The rounding place, a zero divisor and a negative base
said something about a value too. The recomputed number is now in the statement, which a
private record keeps in its body."""
import copy
import io
import json
import pathlib
import tempfile
import unittest

from claim_witness import methods, screen, tarball, verify
from tests_claim import helpers as h
from tests_claim import test_keep_api as k
from tests_claim import test_record_methods as rm
from tests_claim.helpers import claim, obj_item, request

MID = "compute.figure"
SALARIES = b"name,Jane Roe salary,bonus\na,48250,1\nb,0,x\n"
FIXED_WORDS = {"operation": set(methods.compute_figure.OPERATIONS),
               "table": {"empty", "not-utf-8-csv"}}
COUNTS = {"cells", "needs", "row", "column"}


def run(params, data):
    table = {"slot": "table", "kind": "object", "sha256": h.sha(data), "media_type": "text/csv", "name": "t.csv", "data": data}
    return methods.run(MID, params, {"table": table})


class Detail(unittest.TestCase):
    def test_the_figures_are_not_in_detail(self):
        r = run({"operation": "sum", "stated": "51000", "columns": ["Jane Roe salary"], "rows": [1]}, SALARIES)
        self.assertEqual((r.finding, r.detail), ("computed-differs", {"operation": "sum", "cells": 1}))

    def test_a_missing_or_unreadable_column_is_named_by_its_place_in_the_request(self):
        r = run({"operation": "sum", "stated": "1", "columns": ["bonus", "Jane Roe pay"]}, SALARIES)
        self.assertEqual((r.finding, r.reason, r.detail), (None, "unreadable", {"column": 2}))
        r = run({"operation": "sum", "stated": "1", "columns": ["Jane Roe salary", "bonus"]}, SALARIES)
        self.assertEqual((r.finding, r.reason, r.detail), (None, "unreadable", {"row": 2, "column": 2}))
        r = run({"operation": "count", "stated": "2", "columns": ["Jane Roe salary"]}, b"name,Jane Roe salary\na,1\nb,\n")
        self.assertEqual((r.finding, r.reason, r.detail), (None, "unreadable", {"row": 2, "column": 1}))

    def test_a_count_does_not_show_the_number_of_cells(self):
        for stated in ("2", "3"):
            r = run({"operation": "count", "stated": stated, "columns": ["name"]}, SALARIES)
            self.assertEqual(r.detail, {"operation": "count"})

    def test_a_zero_or_negative_cell_and_the_size_of_the_figure_are_not_in_detail(self):
        p = {"stated": "5", "columns": ["v"]}
        for op, data, row in (("ratio", b"v\n5\n0\n", 2), ("percentage", b"v\n5\n0\n", 2), ("percent-change", b"v\n0\n5\n", 1),
                              ("percent-change", b"v\n-5\n5\n", 1)):
            r = run(dict(p, operation=op), data)
            self.assertEqual((r.finding, r.reason, r.detail), (None, "unreadable", {"row": row, "column": 1}), op)
            lines = data.split(b"\n")
            lines[row] = b"n/a"  # the same answer as for a cell that is not a number
            self.assertEqual(run(dict(p, operation=op), b"\n".join(lines)).detail, r.detail, op)
        r = run({"operation": "ratio", "stated": "5", "columns": ["a", "b"], "rows": [2]}, b"a,b\n1,1\n5,0\n")
        self.assertEqual(r.detail, {"row": 2, "column": 2})
        r = run({"operation": "sum", "stated": "13,000", "columns": ["v"], "significant": 2}, b"v\n12345\n1000\n")
        self.assertEqual((r.finding, r.detail), ("computed-matches", {"operation": "sum", "cells": 2}))

    def test_every_field_is_a_count_a_place_or_a_fixed_word(self):
        two = {"columns": ["Jane Roe salary"], "rows": [1, 2]}
        cases = [dict(two, operation=op, stated=s) for op in methods.compute_figure.OPERATIONS for s in ("48250", "7")]
        cases += [{"operation": "sum", "stated": "1", "columns": ["absent"]}, {"operation": "ratio", "stated": "1", "columns": ["name"]},
                  {"operation": "sum", "stated": "1", "columns": ["bonus"], "rows": [9]}]
        cases = [(c, SALARIES) for c in cases] + [(dict(two, operation="percent-change", stated="1"), b"Jane Roe salary\n-4\n5\n"),
                                                  (dict(two, operation="sum", stated="1"), b"\xff\xfe"),
                                                  (dict(two, operation="sum", stated="1"), b"")]
        for params, data in cases:
            for key, v in run(params, data).detail.items():
                if key in FIXED_WORDS:
                    self.assertIn(v, FIXED_WORDS[key], params)
                else:
                    self.assertIn(key, COUNTS, params)
                    self.assertIs(type(v), int, params)


class Statement(unittest.TestCase):
    def said(self, params, data, assertion=True):
        return methods.render_statement(MID, assertion, run(params, data).vars)

    def test_the_statement_gives_the_recomputed_number(self):
        p = {"operation": "sum", "columns": ["v"]}
        t = b"v\n1.20\n2.35\n3.10\n"
        self.assertEqual(self.said(dict(p, stated="6.75"), t),
                         f"The sum of 3 selected cells of {h.sha(t)} is 6.75 at the stated rounding (recomputed: 6.65).")
        self.assertEqual(self.said(dict(p, stated="6.75"), t, False),
                         f"The sum of 3 selected cells of {h.sha(t)} is not 6.75 at the stated rounding (recomputed: 6.65).")
        self.assertIn("is 6.7 at the stated rounding (recomputed: 6.7).", self.said(dict(p, stated="6.7"), t))  # the value that matched
        self.assertIn("(recomputed: 13,000).", self.said(dict(p, stated="13,000", significant=2), b"v\n12345\n\"1,000\"\n"))
        self.assertIn("(recomputed: -19.5%).", self.said({"operation": "percent-change", "stated": "19.5%", "columns": ["v"]}, b"v\n200\n161\n"))
        self.assertIn("(recomputed: 0).", self.said(dict(p, stated="0"), b"v\n0\n"))

    def test_the_statement_says_why_nothing_was_computed(self):
        p = {"stated": "5", "columns": ["v"]}
        self.assertIn("is 5 at the stated rounding (not computed: division by zero).", self.said(dict(p, operation="ratio"), b"v\n5\n0\n"))
        self.assertIn("(not computed: the base is negative).", self.said(dict(p, operation="percent-change"), b"v\n-5\n5\n", False))

    def test_without_a_recomputed_number_the_statement_is_as_before(self):
        t = b"v\nx\n"
        self.assertEqual(self.said({"operation": "sum", "stated": "1", "columns": ["v"]}, t),
                         f"The sum of 1 selected cells of {h.sha(t)} is 1 at the stated rounding.")


class ThroughTheApi(k.Base, unittest.TestCase):
    def check(self, visibility, data, **params):
        body = request(claim(MID, params), [obj_item("table", data, "text/csv", "table.csv")], visibility)
        code, out, _ = self.s.witness_call(body)
        self.assertEqual(code, 200, out)
        return out

    def verify(self, out, data, tar):
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-figure-"))
        (d / "a.json").write_text(json.dumps(out))
        (d / "keys.json").write_text(json.dumps(self.s.call("GET", "/.well-known/witness.json", key=None)[1]["key_list"]))
        (d / "m.tar.gz").write_bytes(tar)
        (d / "t.csv").write_bytes(data)
        args = ["--envelope", str(d / "a.json"), "--keys", str(d / "keys.json"), "--methods", str(d / "m.tar.gz"), "--evidence", str(d / "t.csv")]
        if out.get("disclosure"):
            (d / "disclosure.json").write_text(json.dumps(out["disclosure"]))
            args += ["--disclosure", str(d / "disclosure.json")]
        buf = io.StringIO()
        return verify.main(args, out=buf), buf.getvalue()

    def test_the_open_part_of_a_private_record_shows_no_figure_and_no_name(self):
        for params in ({"operation": "sum", "stated": "51000", "columns": ["Jane Roe salary"], "rows": [1]},
                       {"operation": "sum", "stated": "48,250", "columns": ["Jane Roe salary"], "rows": [1]},
                       {"operation": "sum", "stated": "51000", "columns": ["Jane Roe pay"]}):
            out = self.check("private", SALARIES, **params)
            shown = json.dumps(h.payload_of(out["envelope"]))
            for word in ("48250", "48,250", "51000", "Jane"):
                self.assertNotIn(word, shown, params)
        self.assertNotIn("recomputed", shown)

    def test_the_owner_still_gets_the_recomputed_number_and_the_record_verifies(self):
        out = self.check("private", SALARIES, operation="sum", stated="51000", columns=["Jane Roe salary"], rows=[1])
        self.assertIn("(recomputed: 48,250)", out["disclosure"]["body"]["statement"])
        rc, text = self.verify(out, SALARIES, tarball.build_methods_tarball())
        self.assertEqual(rc, 0, text)
        self.assertIn("PASS method-rerun: compute.figure 1.4.0", text)

    def test_a_large_honest_total_is_not_taken_for_a_phone_number(self):
        data = b"v\n123456789\n1\n"
        out = self.check("public", data, operation="sum", stated="123,456,790", columns=["v"])
        self.assertIn("(recomputed: 123,456,790)", h.payload_of(out["envelope"])["predicate"]["statement"])

    def test_a_recomputed_number_with_many_decimals_is_not_taken_for_a_phone_number(self):
        for op, stated, extra, shown in (("ratio", "0.5", {"decimals": 8}, "0.50000000"), ("ratio", "0.7", {"decimals": 8}, "0.66666667"),
                                         ("percentage", "50%", {"decimals": 10}, "50.0000000000%"), ("ratio", "0.5", {"significant": 9}, "0.500000000")):
            data = b"v\n2\n3\n" if stated == "0.7" else b"v\n2\n4\n"
            out = self.check("public", data, operation=op, stated=stated, columns=["v"], **extra)
            self.assertIn(f"(recomputed: {shown})", h.payload_of(out["envelope"])["predicate"]["statement"])

    def test_a_long_number_the_caller_wrote_is_still_screened(self):
        body = request(claim(MID, {"operation": "sum", "stated": "601234567", "columns": ["v"]}),
                       [obj_item("table", b"v\n601234567\n", "text/csv", "table.csv")], "public")
        code, out, _ = self.s.witness_call(body)
        self.assertEqual((code, out["error"]), (422, "personal-data"), out)

    def test_a_changed_recomputed_number_does_not_verify(self):
        out = self.check("private", SALARIES, operation="sum", stated="51000", columns=["Jane Roe salary"], rows=[1])
        bad = copy.deepcopy(out)
        bad["disclosure"]["body"]["statement"] = bad["disclosure"]["body"]["statement"].replace("48,250", "51,000")
        rc, text = self.verify(bad, SALARIES, tarball.build_methods_tarball())
        self.assertNotEqual(rc, 0, text)


class Disclosed(rm.Base, unittest.TestCase):
    def test_a_private_figure_with_many_decimals_can_be_published(self):
        code, out, _ = self.s.witness_call(request(claim(MID, {"operation": "ratio", "stated": "0.7", "columns": ["v"], "decimals": 8}), [
            obj_item("table", b"v\n2\n3\n", "text/csv", "table.csv")], "private"))
        self.assertEqual(code, 200, out)
        self.keep(out)
        self.seal_all()
        code, shown = self.run_disclose(out["record_id"], out["disclosure"])
        self.assertEqual(code, 200, shown)
        self.assertIn("(recomputed: 0.66666667)", json.dumps(rm.predicate(shown)))


class ScreenedTexts(unittest.TestCase):
    SAID = "The ratio of 2 selected cells of {} is 0.7 at the stated rounding (recomputed: 0.66666667)."

    def texts(self, method, table, claim_statement=None):
        return screen.caller_texts({"claim": {"method": method, "params": {}, "statement": claim_statement}, "statement": self.SAID.format(table)})

    def test_only_the_witness_own_number_at_the_end_is_left_out(self):
        cut = "The ratio of 2 selected cells of {} is 0.7 at the stated rounding."
        self.assertEqual(self.texts(MID, "t"), [cut.format("t")])
        words = "https://example.com/ (recomputed: 0.12345678)."  # the same words anywhere else stay
        self.assertEqual(self.texts(MID, words, words), [words, cut.format(words)])
        self.assertEqual(self.texts("match.exact", "t"), [self.SAID.format("t")])


if __name__ == "__main__":
    unittest.main()
