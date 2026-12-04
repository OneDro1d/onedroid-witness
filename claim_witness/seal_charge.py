"""The seal charge (RED stub: tests_claim/test_seal_charge.py states the rule)."""
FEED = CHAIN = MARKUP = MIN_CREDITS = CREDIT_USD = STALE_S = None
SEL_LATEST, SEL_DECIMALS = "0xfeaf968c", "0x313ce567"


class RateError(Exception):
    pass


def read_rate(rpc, block, timeout=None):
    raise NotImplementedError


def charge_of(batch):
    raise NotImplementedError
