"""The seal charge (D6 follow-up, decision 257). Michal, 28 Nov 2026: "zero until mainnet, 3x the exact amount, with a 1 credit
minimum"; trilix 3f13d5de point 3 and 4 Dec 2026 (the implementation choices under that rule).

A record sealed in a batch whose Base MAINNET anchor landed costs

    credits = max(1, ceil(3 x usd / 0.001)),   usd = (total_wei / leaves) x answer / 10^decimals / 10^18

in decimal arithmetic: total_wei is the anchor's receipt (receipts.py, decision 256), leaves the batch's size, and answer and
decimals the Chainlink ETH / USD feed on Base (Shared SVR, FEED, taken from Chainlink's own docs), read with eth_call at the
anchor's own block through the same RPC (read_rate), so anyone can read the same figure again. The anchor keeps the reading as
`rate: {feed, round_id, answer, decimals, updated_at}`.

The record pays the 1-credit minimum, and the charge names why, when the anchor has no receipt (`no-receipt`: no backfill) or
an unreadable one (`receipt-invalid`), no rate (`no-rate`) or an unreadable one or an answer <= 0 (`rate-invalid`), no block
time (`no-block-time`), or an answer older than 2 x the feed's heartbeat (STALE_S = 2400 s) at the anchor's block time
(`rate-stale`). Base Sepolia, lab-qbft and own batches cost nothing: charge_of answers None. The charge never holds a seal back.

The witness reports the charge; it holds no balance. The BFF settles it as the record's own ledger line (BD3)."""
import datetime as dt
from decimal import ROUND_CEILING, Context, Decimal, InvalidOperation

from . import verify

FEED = "0x50015f8b17fb2C290Dde41fDc246ed0dcEE93a8b"  # ETH / USD, Shared SVR, Base mainnet, 8 decimals, heartbeat 1200 s
CHAIN = "base"
MARKUP = 3
MIN_CREDITS = 1
CREDIT_USD = Decimal("0.001")
STALE_S = 2400  # 2 x the feed's 1200 s heartbeat
SEL_LATEST = "0xfeaf968c"  # latestRoundData()
SEL_DECIMALS = "0x313ce567"  # decimals()
TIMEOUT_S = 10.0
_CTX = Context(prec=28)  # pinned: the share's digits never depend on the process's decimal context


class RateError(Exception):
    pass


def _iso(seconds):
    return dt.datetime.fromtimestamp(seconds, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(s):
    if not isinstance(s, str):
        raise ValueError("not a time")
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


def _words(result, n):
    if not isinstance(result, str) or not result.startswith("0x") or len(result) < 2 + 64 * n:
        raise RateError(f"the feed answered {n} word(s) too few")
    try:
        return [int(result[2 + 64 * i:2 + 64 * (i + 1)], 16) for i in range(n)]
    except ValueError:
        raise RateError("the feed's answer is not hex") from None


def _call(rpc, data, block, timeout):
    try:
        return verify._rpc_call(rpc, "eth_call", [{"to": FEED, "data": data}, hex(block)], timeout)
    except verify.ChainError as e:
        raise RateError(str(e)) from None


def read_rate(rpc, block, timeout=TIMEOUT_S):
    """The feed's latestRoundData and decimals at `block` (an int), or RateError naming why. The caller has checked the RPC's
    chain id."""
    if isinstance(block, bool) or not isinstance(block, int) or block < 0:
        raise RateError("the anchor has no block number")
    round_id, answer, _started, updated, _in_round = _words(_call(rpc, SEL_LATEST, block, timeout), 5)
    if answer >= 1 << 255:
        answer -= 1 << 256  # int256
    (decimals,) = _words(_call(rpc, SEL_DECIMALS, block, timeout), 1)
    if decimals > 36:
        raise RateError(f"the feed's decimals {decimals} is not a price's")
    try:
        updated_at = _iso(updated)
    except (OverflowError, OSError, ValueError):
        raise RateError("the feed's updatedAt is not a time") from None
    return {"feed": FEED, "round_id": str(round_id), "answer": str(answer), "decimals": decimals, "updated_at": updated_at}


def _anchor(batch):
    if not isinstance(batch, dict) or batch.get("state") not in ("anchored", "pending"):
        return None
    n = batch.get("notary")
    if not isinstance(n, dict) or n.get("status") != "landed":
        return None
    for a in n.get("anchors") or []:
        if (isinstance(a, dict) and a.get("chain") == CHAIN and a.get("state") == "landed"
                and isinstance(a.get("tx_hash"), str) and a["tx_hash"]):
            return a
    return None


def _size(batch):
    for v in (batch.get("size"), (batch.get("header") or {}).get("size")):
        if isinstance(v, int) and not isinstance(v, bool) and v > 0:
            return v
    return None


def charge_of(batch):
    """The charge of each record of a stored batch: {credits, usd, share_wei, chain, tx_hash, rate, reason}, or None when the
    batch has no landed Base mainnet anchor (no charge)."""
    a = _anchor(batch)
    if a is None:
        return None
    r = a.get("rate") if isinstance(a.get("rate"), dict) else None
    block = a.get("block") if isinstance(a.get("block"), int) and not isinstance(a.get("block"), bool) else None
    out = {"credits": MIN_CREDITS, "usd": None, "share_wei": None, "chain": CHAIN, "tx_hash": a["tx_hash"], "block": block,
           "rate": r, "reason": None}

    def minimum(reason):
        return dict(out, reason=reason)

    rec = a.get("receipt")
    if not isinstance(rec, dict):
        return minimum("no-receipt")
    size = _size(batch)
    try:
        total = Decimal(str(rec.get("total_wei")))
        if not total.is_finite() or total < 0 or total != total.to_integral_value() or size is None:
            raise InvalidOperation
    except (InvalidOperation, ValueError):
        return minimum("receipt-invalid")
    if r is None:
        return minimum("no-rate")
    try:
        answer = Decimal(str(r.get("answer")))
        decimals = r.get("decimals")
        if (not answer.is_finite() or answer != answer.to_integral_value() or isinstance(decimals, bool)
                or not isinstance(decimals, int) or not 0 <= decimals <= 36):
            raise InvalidOperation
        updated = _parse_iso(r.get("updated_at"))
    except (InvalidOperation, ValueError):
        return minimum("rate-invalid")
    if answer <= 0:
        return minimum("rate-invalid")
    try:
        at = _parse_iso(a.get("block_time"))
    except ValueError:
        return minimum("no-block-time")
    if (at - updated).total_seconds() > STALE_S:
        return minimum("rate-stale")
    # trilix change 1: the credits in integers only, exactly: ceil(3 x total x answer / (leaves x 10^(decimals+18) x 0.001))
    per_credit = CREDIT_USD.as_integer_ratio()  # (1, 1000)
    num = MARKUP * int(total) * int(answer) * per_credit[1]
    den = size * 10 ** (decimals + 18) * per_credit[0]
    credits = -(-num // den)
    share = _CTX.divide(total, Decimal(size))  # for display only
    usd = _CTX.multiply(share, answer).scaleb(-(decimals + 18), _CTX)
    return dict(out, credits=max(MIN_CREDITS, credits), usd=str(usd.normalize(_CTX)), share_wei=str(share))
