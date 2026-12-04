"""D6 seal charge input (trilix 3f13d5de point 1, under Michal's 28 Nov 2026 rule "3x the exact amount, with a 1 credit
minimum"): the receipt of each landed anchor on a public chain, kept with the seal. The charge itself is not coded here.

    WITNESS_CHAIN_RPC="base=https://mainnet.base.org,base-sepolia=https://sepolia.base.org"

One CHAIN=URL per public chain (verify.PUBLIC_CHAINS; never lab-qbft, never a bare URL), each read only for that chain's
anchors. Before the first receipt of a chain the RPC must answer eth_chainId with the chain's id (verify.CHAIN_IDS); an RPC for
another chain is never read as this one.

The sealer calls add_receipts on every landed notary answer. Each landed anchor on a chain with an RPC gets

    "receipt": {"gas_used", "effective_gas_price", "l1_fee", "total_wei"}   decimal strings (wei overflows a JSON double);
                                                                           l1_fee null when the receipt has no l1Fee

total_wei = gas_used x effective_gas_price + l1_fee (OP Stack receipts carry the L1 data fee as l1Fee). A receipt that cannot be
read is "receipt": null with "receipt_error" naming why (the RPC only by scheme://host:port: a path may carry an API key). It
never holds the seal back: the seal's state is the notary's alone. An anchor whose chain has no RPC, and an anchor on the own
chain, get no receipt field. A receipt read once is kept when the notary is asked again for the same chain and transaction (the
batch stays pending until every anchor is final); an error is read again then.

Decision 257: a landed Base MAINNET anchor also gets `rate`, the Chainlink ETH / USD reading at the anchor's block
(seal_charge.read_rate), or `rate: null` with `rate_error`; kept and read again the same way as the receipt."""
from . import seal_charge, verify

SETTING = "WITNESS_CHAIN_RPC"
TIMEOUT_S = 10.0
RECEIPT_FIELDS = ("gas_used", "effective_gas_price", "l1_fee", "total_wei")


def settings(env):
    """{chain: url} from WITNESS_CHAIN_RPC ({} when unset or empty). ValueError on a bare URL, a chain that is not public, a URL
    that is not http(s), or a chain given twice."""
    raw = (env.get(SETTING) or "").strip()
    if not raw:
        return {}
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    for p in parts:
        chain, sep, url = p.partition("=")
        if not sep or not chain.strip() or not url.strip():
            raise ValueError(f"{SETTING}: {p!r} is not CHAIN=URL (CHAIN one of {', '.join(verify.PUBLIC_CHAINS)})")
    try:
        return verify.rpc_map(parts)
    except ValueError as e:
        raise ValueError(f"{SETTING}: {e}") from None


def from_env(env):
    rpcs = settings(env)
    return ReceiptReader(rpcs) if rpcs else None


class ReceiptError(Exception):
    pass


def _amount(receipt, field, required=True):
    v = receipt.get(field)
    if v is None and not required:
        return None
    try:
        return verify._hex_int(v)
    except (ValueError, TypeError):
        raise ReceiptError(f"the receipt's {field} is not a hex quantity") from None


class ReceiptReader:
    def __init__(self, rpcs, timeout=TIMEOUT_S):
        self.rpcs = dict(rpcs)
        self.chains = sorted(self.rpcs)
        self.timeout = float(timeout)
        self._chain_ok = set()  # chains whose RPC answered the right chain id (asked again after a refusal or an error)

    def _check_chain(self, chain):
        if chain not in self._chain_ok:
            ok, why = verify.check_chain_id(self.rpcs[chain], chain, self.timeout)
            if not ok:
                raise ReceiptError(why)
            self._chain_ok.add(chain)

    def read_rate(self, chain, block):
        """Decision 257: the ETH / USD feed at the anchor's block (seal_charge.read_rate), or ReceiptError naming why."""
        self._check_chain(chain)
        try:
            return seal_charge.read_rate(self.rpcs[chain], block, self.timeout)
        except seal_charge.RateError as e:
            raise ReceiptError(str(e)) from None

    def read(self, chain, tx_hash):
        """The receipt fields of `tx_hash` on `chain`, or ReceiptError naming why."""
        rpc = self.rpcs[chain]
        self._check_chain(chain)
        try:
            receipt = verify._rpc_call(rpc, "eth_getTransactionReceipt", [tx_hash], self.timeout)
        except verify.ChainError as e:
            raise ReceiptError(str(e)) from None
        if receipt is None:
            raise ReceiptError(f"no receipt yet for {tx_hash} on {chain}")
        if not isinstance(receipt, dict):
            raise ReceiptError("the receipt is not a JSON object")
        got = receipt.get("transactionHash")
        if not isinstance(got, str) or got.lower() != tx_hash.lower():
            raise ReceiptError(f"the RPC answered the receipt of another transaction for {tx_hash}")
        gas, price, l1 = _amount(receipt, "gasUsed"), _amount(receipt, "effectiveGasPrice"), _amount(receipt, "l1Fee", False)
        return {"gas_used": str(gas), "effective_gas_price": str(price), "l1_fee": None if l1 is None else str(l1),
                "total_wei": str(gas * price + (l1 or 0))}

    def add_receipts(self, result, previous=None):
        """`result` with a receipt on each landed anchor of a chain this reader has an RPC for (a new dict; `result` is not
        changed). `previous` is the batch's stored notary result: a receipt it holds for the same chain and transaction is
        kept, not read again."""
        if not isinstance(result, dict) or result.get("status") != "landed":
            return result
        kept, kept_rates = {}, {}
        for a in (previous or {}).get("anchors") or []:
            if isinstance(a, dict) and isinstance(a.get("receipt"), dict):
                kept[(a.get("chain"), a.get("tx_hash"))] = a["receipt"]
            if isinstance(a, dict) and isinstance(a.get("rate"), dict):
                kept_rates[(a.get("chain"), a.get("tx_hash"))] = a["rate"]
        anchors = []
        for a in result.get("anchors") or []:
            a = dict(a) if isinstance(a, dict) else a
            if (isinstance(a, dict) and a.get("chain") in self.rpcs and a.get("state") == "landed"
                    and isinstance(a.get("tx_hash"), str) and a["tx_hash"]):
                old = kept.get((a["chain"], a["tx_hash"]))
                if old is not None:
                    a["receipt"] = dict(old)
                else:
                    try:
                        a["receipt"] = self.read(a["chain"], a["tx_hash"])
                    except ReceiptError as e:
                        a["receipt"], a["receipt_error"] = None, " ".join(str(e).split())[:300]
                if a["chain"] == seal_charge.CHAIN:  # decision 257: the rate the seal charge is priced at
                    old = kept_rates.get((a["chain"], a["tx_hash"]))
                    if old is not None:
                        a["rate"] = dict(old)
                    else:
                        try:
                            a["rate"] = self.read_rate(a["chain"], a.get("block"))
                        except ReceiptError as e:
                            a["rate"], a["rate_error"] = None, " ".join(str(e).split())[:300]
            anchors.append(a)
        return dict(result, anchors=anchors)
