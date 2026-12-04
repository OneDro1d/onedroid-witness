"""D6 seal charge input (trilix 3f13d5de point 1): the receipt of each landed public anchor. RED stub: the interface only."""


def settings(env):
    return {}


def from_env(env):
    return None


class ReceiptReader:
    def __init__(self, rpcs, timeout=10.0):
        self.rpcs = dict(rpcs)
        self.chains = sorted(self.rpcs)

    def add_receipts(self, result, previous=None):
        return result
