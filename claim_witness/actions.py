"""M-20261128-SIGNER-KEYS A4 and B1: the v2 agent message, the X-OneDroid-Agent header, and the action receipt statement.

v1 (a check, POST /v1/witness, unchanged): JCS {"witness_id", "claim_id", "evidence": sorted refs, "nonce", "agent_time"}
(service.Witness.agent_message). v2 (every other account action):

    JCS {"v": 2, "witness_id": <witness id>, "action": <name>, "target": <target>, "nonce": <nonce>, "agent_time": <time>}

    observe          POST   /v1/observe                          the URL exactly as sent
    keep             POST   /v1/records/{id}/keep                the record id
    share-create     POST   /v1/records/{id}/shares              the record id
    share-revoke     DELETE /v1/records/{id}/shares/{token_id}   "<record id>/<token_id>"
    takedown         POST   /v1/records/{id}/takedown            the record id
    delete           DELETE /v1/records/{id}                     the record id
    delete-evidence  DELETE /v1/records/{id}/evidence            the record id

The block {agent_key_id, agent_sig, nonce, agent_time} travels in the JSON body field `agent` or in the header
X-OneDroid-Agent = base64url without padding of the block's JCS bytes; both at once is 400 invalid-agent.

A receipt (B1) is an in-toto Statement, predicateType https://onedroid.ai/witness/action/v1, subject [{"name": "action",
"digest": {"sha256": H(canonical predicate)}}], predicate {action, target, account, agent: null | {agent, agent_key_id,
agent_sig, nonce, agent_time}, at, result, witness: {id, key_id, key_list_seq}}.

Standard library and the package's jcs/ids only: no import of service (which imports this module)."""
import base64
import binascii

from . import ids, jcs
from .schemas import ACTION_TYPE, STATEMENT_TYPE

AGENT_HEADER = "X-OneDroid-Agent"
V2_ACTIONS = ("observe", "keep", "share-create", "share-revoke", "takedown", "delete", "delete-evidence")
MAX_HEADER = 4096


def agent_message_v2(witness_id, action, target, nonce, agent_time):
    """The bytes an agent signs for a v2 action."""
    return jcs.canonical({"v": 2, "witness_id": witness_id, "action": action, "target": target, "nonce": nonce,
                          "agent_time": agent_time})


def encode_header(block):
    return base64.urlsafe_b64encode(jcs.canonical(block)).decode("ascii").rstrip("=")


def decode_header(value):
    """The agent block in an X-OneDroid-Agent header; ValueError when it is not base64url of a JSON object."""
    v = (value or "").strip()
    if not v or len(v) > MAX_HEADER or not all(c.isalnum() or c in "-_=" for c in v):
        raise ValueError("X-OneDroid-Agent: base64url (no padding) of the agent block's JCS bytes")
    try:
        raw = base64.urlsafe_b64decode(v.rstrip("=") + "=" * (-len(v.rstrip("=")) % 4))
        obj = jcs.loads_strict(raw)
    except (binascii.Error, ValueError, jcs.CanonicalError):
        raise ValueError("X-OneDroid-Agent: base64url (no padding) of the agent block's JCS bytes") from None
    if not isinstance(obj, dict):
        raise ValueError("X-OneDroid-Agent: the agent block is a JSON object")
    return obj


def receipt_statement(action, target, account, agent, at, result, witness):
    pred = {"action": action, "target": target, "account": account, "agent": agent, "at": at, "result": result,
            "witness": witness}
    return {"_type": STATEMENT_TYPE, "subject": [{"name": "action", "digest": {"sha256": ids.sha256_hex(jcs.canonical(pred))}}],
            "predicateType": ACTION_TYPE, "predicate": pred}
