"""compute.figure 1.4.0 (brief-gaps W2, R16a; 1.1.0 percent-change, verification-tools scan 21 Dec 2026): does a stated figure
follow from the selected cells of a table? Findings: + computed-matches, - computed-differs. No model: the figure is recomputed
by code with exact decimals.

Params (checked in methods/__init__.py): operation sum|difference|ratio|percentage|average|count|percent-change, stated (the
number as written: digits, optional sign, optional comma thousands groups, optional decimals, and a trailing % for percentage
and percent-change only),
columns (header names), rows? (1-based data rows, the header not counted; every row when omitted), decimals? | significant?.
Evidence slot `table`: an object (CSV, UTF-8, the first row is the header) or an observation (its response.body).

The cells are taken row by row, then by column in the order given. difference, ratio, percentage and percent-change take
exactly two cells a, b: a - b, a / b, a / b * 100, (b - a) / a * 100 (the change from a to b as a percentage of a; a = 0 is a
division by zero; a < 0 gives no finding, as writers differ on its sign: the signed formula or
|a|); sum and average add the cells; count counts them (they need not be numbers). Rounding is
`decimals`, else `significant` figures of `stated`, else the decimals of `stated` as written. The figure matches when the
recomputed value rounds to it at that last place; an exact half may be rounded up (away from zero) or to even, and nothing
else (1.3.0, rounds_to). detail is
open even in a private record, so it holds nothing about a value and none of the caller's words (1.4.0): the operation and
the number of cells (not for count, where it is the figure). The recomputed number, rounded half-even, or half-up where that
is the one that matches, is in the statement, and so is a division by zero or a negative base. A cell that is not a number or
is empty, an unknown column, a row out of range, a two-cell operation over another number of cells, a division by zero, a
negative percent-change base or a table that is not UTF-8 CSV: no finding, reason unreadable. detail gives a place, never a
value: the data row, and the column by its place (from 1) in the request's columns, the same for every cell that stops the
computation, whatever is in it."""
import csv
import decimal
import io
import re

from . import observed
from .result import Result

VERSION = "1.4.0"  # 1.1.0 (library 1.32.0): percent-change, (b - a) / a * 100. 1.2.0 (library 1.35.0): external F2
# 1.3.0 (library 1.36.0): external round 2 c, a tie matches half-up and half-even only
# 1.4.0 (library 1.37.0): nothing about a value and no column name in detail, the recomputed number in the statement (decision 282)
OPERATIONS = ("sum", "difference", "ratio", "percentage", "average", "count", "percent-change")
TWO_CELL = ("difference", "ratio", "percentage", "percent-change")
PERCENT = ("percentage", "percent-change")  # the operations whose `stated` may end in %
MAX_NUMBER = 64  # characters of a number, in the claim and in a cell: exact at the precision run() sets
MAX_COLUMNS, MAX_ROWS, MAX_DECIMALS, MAX_SIGNIFICANT = 20, 1000, 10, 15
NUMBER = re.compile(r"^[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d+))?$", re.ASCII)  # ASCII digits only (holdout F5)


def rounds_to(value, stated, unit):
    """Whether value, rounded to a whole number of units, is stated. Off a tie there is one answer (within half a unit); an
    exact half may be rounded away from zero (half-up) or to the even unit, the two rules writers use, never the third way
    (3.5 is 4 under both, never 3; 2.5 is 3 or 2)."""
    off, half = abs(value - stated), unit / 2
    if off != half:
        return off < half
    return abs(stated) > abs(value) or (stated / unit) % 2 == 0


def parse_number(text, percent=False):
    """(Decimal, decimals as written) for a number as written, or None. A trailing % is allowed only when percent."""
    if not isinstance(text, str):
        return None
    t = text.strip()
    if len(t) > MAX_NUMBER:
        return None
    if percent and t.endswith("%"):
        t = t[:-1].rstrip()
    m = NUMBER.match(t)
    if not m:
        return None
    return decimal.Decimal(t.replace(",", "")), len(m.group(1) or "")


def _table_bytes(table):
    if table.get("kind") == "observation":
        return table["files"].get("response.body")
    return table["data"]


def _vars(params, table, cells):
    if table.get("kind") == "observation":
        v = observed.vars_of(table)
        where = f"{v['url']} observed at {v['fetched_at']}"
    else:
        where = table["sha256"]
    return {"operation": params["operation"], "stated": params["stated"], "cells": cells, "table": where}


def _select(data, params):
    """(cells, None) or (None, detail of why the table cannot be read)."""
    try:
        rows = list(csv.reader(io.StringIO(data.decode("utf-8-sig"), newline="")))
    except (UnicodeDecodeError, csv.Error):
        return None, {"table": "not-utf-8-csv"}
    if not rows:
        return None, {"table": "empty"}
    header = [c.strip() for c in rows[0]]
    body = [r for r in rows[1:] if any(c.strip() for c in r)]  # a fully blank line is not a data row (holdout F1)
    idx = []
    for place, name in enumerate(params["columns"], 1):
        if header.count(name) != 1:  # absent, or named twice: which column the claim means is not known (holdout F2)
            return None, {"column": place}
        idx.append(header.index(name))
    wanted = params.get("rows") or list(range(1, len(body) + 1))
    cells = []
    for r in wanted:
        if r > len(body):
            return None, {"row": r}
        row = body[r - 1]
        for place, i in enumerate(idx, 1):
            cells.append((r, place, row[i] if i < len(row) else ""))
    return cells, None


def _compute(op, nums):
    """(value, None), or (None, why): (text for the statement, index of the cell) when a cell's value is the cause, a detail
    when the number of cells is. run() has refused sum and average over no cells."""
    if op in ("sum", "average"):
        total = sum(nums, decimal.Decimal(0))
        if op == "sum":
            return total, None
        return total / len(nums), None
    if len(nums) != 2:
        return None, {"cells": len(nums), "needs": 2}
    a, b = nums
    if op == "difference":
        return a - b, None
    if op == "percent-change":
        if a == 0:
            return None, ("division by zero", 0)
        if a < 0:  # writers differ: signed (b - a) / a or (b - a) / |a|; the witness picks neither (decision 272)
            return None, ("the base is negative", 0)
        return (b - a) / a * 100, None
    if b == 0:
        return None, ("division by zero", 1)
    return (a / b) * (100 if op == "percentage" else 1), None


def run(params, evidence):
    table = evidence["table"]
    op = params["operation"]
    stated, written = parse_number(params["stated"], percent=op in PERCENT)
    if table.get("kind") == "observation":
        problem = observed.page_problem(table)
        if problem:
            return Result(None, problem[1], _vars(params, table, 0), reason=problem[0])
    data = _table_bytes(table)
    if data is None:
        return Result(None, {"table": "empty"}, _vars(params, table, 0), reason="unreadable")
    cells, why = _select(data, params)
    if why is not None:
        return Result(None, why, _vars(params, table, 0), reason="unreadable")
    vars_ = _vars(params, table, len(cells))
    for r, place, text in cells:  # an empty or missing cell is unreadable for every operation, count too (holdout F1)
        if not text.strip():
            return Result(None, {"row": r, "column": place}, vars_, reason="unreadable")
    if not cells and op in ("sum", "average"):  # a figure over no cells says nothing about the table (holdout F4)
        return Result(None, {"cells": 0}, vars_, reason="unreadable")
    with decimal.localcontext() as ctx:
        ctx.prec = 200
        if op == "count":
            value = decimal.Decimal(len(cells))
        else:
            nums = []
            for r, place, text in cells:
                got = parse_number(text)
                if got is None:
                    return Result(None, {"row": r, "column": place}, vars_, reason="unreadable")
                nums.append(got[0])
            value, why = _compute(op, nums)
            if isinstance(why, tuple):
                r, place, _ = cells[why[1]]
                return Result(None, {"row": r, "column": place}, dict(vars_, why=why[0]), reason="unreadable")
            if why is not None:
                return Result(None, why, vars_, reason="unreadable")
        if "decimals" in params:
            places = params["decimals"]
        elif "significant" in params:
            places = params["significant"] - 1 - (stated.adjusted() if stated != 0 else 0)
        else:
            places = written
        # external F2 (1.2.0): never coarser than the stated number's written digits. Zeros after the point are written
        # digits ("28.0" is read at tenths, trilix F2b); only an integer's trailing zeros may be read coarser ("13,000").
        if written > 0:
            places = max(places, written)
        elif stated != 0:
            places = max(places, -stated.normalize().as_tuple().exponent)
        matches = rounds_to(value, stated, decimal.Decimal(1).scaleb(-places))
        scaled = int((stated if matches else value).scaleb(places).to_integral_value(decimal.ROUND_HALF_EVEN))
        # grouped by commas: nine digits in a row read as a phone number when a public statement is screened
        vars_["recomputed"] = f"{decimal.Decimal(scaled).scaleb(-places):,f}" + ("%" if op in PERCENT else "")
        vars_["decimals"] = places  # not in detail: -3 would say that a private figure is in the thousands
    detail = {"operation": op} if op == "count" else {"operation": op, "cells": len(cells)}
    return Result("computed-matches" if matches else "computed-differs", detail, vars_)
