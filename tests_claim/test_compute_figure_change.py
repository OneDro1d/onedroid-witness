"""compute.figure 1.1.0 (library 1.32.0): operation percent-change, the change from a first cell a to a second cell b as a
percentage of a: (b - a) / a * 100 (trilix's verification-tools scan, 21 Dec 2026, item 4: figures in tables such as
"Arm +24.2% (157.04 -> 195.04)").
- Two cells, taken like the other two-cell operations: row by row, then by column in the order given. So
  columns [old, new] on one row, or one column with rows [old_row, new_row], give a = old and b = new.
- `stated` may carry a sign and a trailing %: "+24.2%", "-1.8%", "24.2". Rounding as for every operation.
- a = 0 is a division by zero: no finding, reason unreadable.
- a < 0 gives no finding either, reason unreadable, detail {"base": "negative"}: writers differ on the sign of a change from
  a negative base (signed formula or |a|), so the witness picks neither (trilix's gate of #79, 21 Dec 2026).
- The other operations are unchanged (tests_claim/test_compute_figure.py)."""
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
# rows of blog.optima.financial/data/week-to-18-dec/perp-moves-2026-12-11-to-12-18.csv (3 of its 11 columns)
MOVES = (b"coin,perp_close_11dec_21z,perp_close_18dec_21z,perp_week_pct\n"
         b"xyz:ARM,157.04,195.04,24.2\n"
         b"xyz:SMSN,136.58,134.06,-1.8\n"
         b"xyz:ZERO,0,5,\n")
LONG = b"date,close\n2026-12-11,1165000\n2026-12-18,1225000\n"  # SK hynix closes in won: +5.15%


def obj(data, name="moves.csv"):
    return {"slot": "table", "kind": "object", "sha256": h.sha(data), "media_type": "text/csv", "name": name, "data": data}


def run(params, data):
    return methods.run(MID, params, {"table": obj(data)})


def change(stated, row, **extra):
    return dict({"operation": "percent-change", "stated": stated,
                 "columns": ["perp_close_11dec_21z", "perp_close_18dec_21z"], "rows": [row]}, **extra)


class Versions(unittest.TestCase):
    def test_method_1_1_0_in_library_1_32_0(self):
        m = methods.get(MID)
        self.assertEqual(m.version, "1.2.0")  # 1.2.0 (library 1.35.0): external F2
        self.assertEqual(methods.LIBRARY_VERSION, "1.35.0")
        self.assertIn("percent-change", m.params_schema["properties"]["operation"]["enum"])


class Params(unittest.TestCase):
    def test_a_sign_and_a_trailing_percent_are_taken(self):
        for stated in ("+24.2%", "-1.8%", "24.2", "24.2 %", "+5.15%"):
            methods.get(MID).check_params(change(stated, 1))

    def test_a_percent_is_still_refused_for_the_other_operations(self):
        with self.assertRaises(ParamsError):
            methods.get(MID).check_params({"operation": "difference", "stated": "5%", "columns": ["perp_week_pct"]})

    def test_a_stated_that_is_not_a_number_is_refused(self):
        for bad in ("about 24%", "%", "+-1%", "24.2%%"):
            with self.assertRaises(ParamsError, msg=bad):
                methods.get(MID).check_params(change(bad, 1))


class Compute(unittest.TestCase):
    def test_a_rise_matches_at_the_stated_rounding(self):
        r = run(change("+24.2%", 1), MOVES)  # (195.04 - 157.04) / 157.04 = 24.198%
        self.assertEqual(r.finding, "computed-matches")
        self.assertEqual(r.detail, {"operation": "percent-change", "cells": 2, "decimals": 1, "computed_scaled": 242,
                                    "stated_scaled": 242})
        self.assertEqual(run(change("24.2%", 1), MOVES).finding, "computed-matches")
        self.assertEqual(run(change("24.20%", 1), MOVES).finding, "computed-matches")  # 24.198 within 0.005 of 24.20

    def test_a_fall_matches_with_its_sign_and_the_wrong_sign_differs(self):
        self.assertEqual(run(change("-1.8%", 2), MOVES).finding, "computed-matches")  # -1.845%
        r = run(change("+1.8%", 2), MOVES)
        self.assertEqual((r.finding, r.detail["computed_scaled"], r.detail["stated_scaled"]), ("computed-differs", -18, 18))

    def test_a_wrong_figure_differs_and_gives_the_value(self):
        r = run(change("+24.3%", 1), MOVES)
        self.assertEqual((r.finding, r.detail["computed_scaled"], r.detail["stated_scaled"]), ("computed-differs", 242, 243))
        r = run(change("+24.198%", 1, decimals=2), MOVES)
        # external F2 (1.2.0): decimals 2 is coarser than the 3 written, so the written 3 hold, and 24.198 still matches
        self.assertEqual((r.finding, r.detail["computed_scaled"], r.detail["decimals"]), ("computed-matches", 24198, 3))

    def test_one_column_two_rows_gives_the_change_from_the_first_row_to_the_second(self):
        p = {"operation": "percent-change", "stated": "+5.15%", "columns": ["close"], "rows": [1, 2]}
        self.assertEqual(run(p, LONG).finding, "computed-matches")
        self.assertEqual(run(dict(p, rows=[2, 1], stated="-4.90%"), LONG).finding, "computed-matches")  # the other way round

    def test_the_order_of_the_cells_matters(self):
        p = change("+24.2%", 1)
        p["columns"] = ["perp_close_18dec_21z", "perp_close_11dec_21z"]  # a = new, b = old: -19.5%
        r = run(p, MOVES)
        self.assertEqual((r.finding, r.detail["computed_scaled"]), ("computed-differs", -195))

    def test_from_zero_is_unreadable(self):
        r = run(change("+5%", 3), MOVES)
        self.assertEqual((r.finding, r.reason, r.detail), (None, "unreadable", {"division": "by-zero"}))

    def test_from_a_negative_base_is_unreadable_whichever_sign_is_stated(self):
        # trilix's gate of #79 (21 Dec 2026): from -10 to -5 a writer may say +50% (taking |a|, "the loss narrowed by
        # half") or -50% (the signed formula); the convention varies, so the witness picks neither (decision 272).
        losses = b"k,old,new\nloss,-10,-5\nflip,-10,5\nfall,10,-5\n"
        p = {"operation": "percent-change", "columns": ["old", "new"]}
        for stated, row in (("+50%", 1), ("-50%", 1), ("+150%", 2), ("-150%", 2)):
            r = run(dict(p, stated=stated, rows=[row]), losses)
            self.assertEqual((r.finding, r.reason, r.detail), (None, "unreadable", {"base": "negative"}), (stated, row))
        # a positive base with a negative new value is unambiguous: 10 -> -5 is -150%
        self.assertEqual(run(dict(p, stated="-150%", rows=[3]), losses).finding, "computed-matches")

    def test_two_cells_exactly(self):
        r = run({"operation": "percent-change", "stated": "1%", "columns": ["perp_close_11dec_21z"]}, MOVES)
        self.assertEqual((r.finding, r.reason, r.detail), (None, "unreadable", {"cells": 3, "needs": 2}))

    def test_statement_names_the_change(self):
        r = run(change("+24.2%", 1), MOVES)
        self.assertEqual(methods.render_statement(MID, True, r.vars),
                         f"The percent-change of 2 selected cells of {h.sha(MOVES)} is +24.2% at the stated rounding.")


class ThroughTheApi(k.Base, unittest.TestCase):
    def body(self, stated="+24.2%"):
        return request(claim(MID, change(stated, 1), True), [obj_item("table", MOVES, "text/csv", "moves.csv")], "public")

    def test_a_supported_record_costs_one_check(self):
        code, out, _ = self.s.witness_call(self.body())
        self.assertEqual(code, 200, out)
        p = h.payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["finding"], p["outcome"]), ("computed-matches", "SUPPORTED"))
        self.assertEqual(out["price"]["lines"], [{"item": "check", "credits": 1}])

    def test_witness_verify_reruns_it_offline(self):
        code, out, _ = self.s.witness_call(self.body())
        self.assertEqual(code, 200, out)
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-pc-"))
        (d / "a.json").write_text(json.dumps(out))
        code, wk, _ = self.s.call("GET", "/.well-known/witness.json", key=None)
        (d / "keys.json").write_text(json.dumps(wk["key_list"]))
        (d / "m.tar.gz").write_bytes(tarball.build_methods_tarball())
        (d / "moves.csv").write_bytes(MOVES)
        buf = io.StringIO()
        rc = verify.main(["--envelope", str(d / "a.json"), "--keys", str(d / "keys.json"), "--methods", str(d / "m.tar.gz"),
                          "--evidence", str(d / "moves.csv")], out=buf)
        text = buf.getvalue()
        self.assertEqual(rc, 0, text)
        self.assertIn("PASS method-rerun: compute.figure 1.2.0", text)
        self.assertNotIn("FAIL", text)


if __name__ == "__main__":
    unittest.main()
