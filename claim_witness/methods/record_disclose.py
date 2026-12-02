"""record.disclose 1.3.0 (SPEC §4, B5b; 1.3.0 = an original whose seal names a public chain is never "with no public time",
decision 236; 1.2.0 = an original whose landed public anchor has no block time is not anchored,
422 record-not-anchored, never "with no public time"; 1.1.0 = P5 public time: `{sealed}` is "sealed at <earliest public-chain anchor>", or
"with no public time (sealed on OneDroid's own chain only)" for an own-only original, which 1.0.0 dated by our chain):
publishes an earlier private record unchanged. Finding: + disclosed, when both
commitments of the private record's envelope (the claim commitment and the body commitment) match the disclosure {salt, body}
and its seal is anchored. There is no F template: a false assertion, a mismatch, a record that is not private and a record that
is not anchored yet are refused by the witness with 422 before anything is signed, so this method never answers them with a
record. Limits: no new check was made.

Evidence: `record` {id, envelope, seal}, `disclosure` an object (the disclosure JSON's bytes). `{anchor_time}` (a var) is the
earliest landed PUBLIC-chain block time of the original's seal, empty for an own-only seal. Whether the seal itself verifies is record.valid's question, not this one's."""
from . import recordcheck
from .result import Result

NO_PUBLIC_TIME = "with no public time (sealed on OneDroid's own chain only)"


def run(params, evidence):
    rec, d = evidence["record"], evidence["disclosure"]
    verdict, _, anchor = recordcheck.assess_disclose(rec["envelope"], rec.get("seal"), d["data"], rec["id"])
    own_only = verdict == "disclosed" and not anchor  # anchored on OneDroid's own chain only (assess_disclose)
    vars_ = {"id": rec["id"], "anchor_time": anchor or "", "sealed": NO_PUBLIC_TIME if own_only else f"sealed at {anchor or ''}"}
    if verdict == "disclosed":
        return Result("disclosed", {"seal": "anchored-own"} if own_only else {"anchor_time": anchor}, vars_)
    return Result(None, {"commitments": verdict}, vars_, reason="undecided")
