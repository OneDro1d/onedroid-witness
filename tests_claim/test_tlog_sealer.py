"""Rekor v2 beside Base, the sealing side (trilix's option A, 21 Dec 2026). trilix's gate asks for: the log key's purpose line
in the key list; a batch that seals normally while Rekor is unreachable; and (test_tlog.py) a real v2 entry that verifies and
a tampered checkpoint that fails.

- The key list's `log_keys` (like W-9's `sealers`): exactly {purpose: "rekor-entries", alg: "ecdsa-p256", public (SPKI
  b64), log: {url, origin, key (the log's Ed25519 SPKI b64)}, valid_from, valid_to}; carried over by a rotation.
- The signer's tlog_sign(signed batch header) signs sha256(canonical signed header) with the ECDSA P-256 log key, only for a
  header this signer signed and only while that key is listed with purpose rekor-entries.
- The sealer marks each closed public batch {state: pending}; the log round (its own "tlog" thread and lock, never the sealer
  tick) submits one hashedrekord entry per batch (cfg.tlog), best-effort: the anchor and the seal never wait for it; a failure is kept as {state: failed, reason, attempts} and tried again on later ticks; a logged entry is
  kept only after it verifies offline against the pinned log key, the batch's own digest and the listed log key.
- The seal view always carries `tlog`: the entry ({state: logged, ...}), {state: failed, ...}, or {state: off}.
- witness-verify checks a logged entry offline (step 4b); a failed or off entry is a NOTE line, never a FAIL."""
import base64
import hashlib
import io
import json
import socket
import threading
import time
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from claim_witness import jcs, merkle, sealer as sealer_mod, signer, tlog, verify
from tests_claim import helpers as h
from tests_claim.fake_seal import FakeNotary
from tests_claim.helpers import claim, obj_item, request

ORIGIN = "log-test.rekor.example"


def spki(pub):
    return pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


class FakeRekor:
    """Rekor v2's POST /api/v2/log/entries in memory: checks the hashedrekord signature with the verifier key (as Rekor
    does), appends the leaf sha256(0x00 || canonicalized body), answers a TransparencyLogEntry with an RFC 9162 path and a
    C2SP checkpoint signed by its own Ed25519 key."""

    def __init__(self):
        self.key = Ed25519PrivateKey.generate()
        self.leaves, self.bodies, self.calls, self.down = [], [], 0, False

    @property
    def spki(self):
        return spki(self.key.public_key())

    def submit(self, digest_hex, sig_der, pub_der):
        self.calls += 1
        if self.down:
            raise OSError("connection refused")
        pub = serialization.load_der_public_key(pub_der)
        pub.verify(sig_der, bytes.fromhex(digest_hex), ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        body = json.dumps({"apiVersion": "0.0.2", "kind": "hashedrekord", "spec": {"hashedRekordV002": {
            "data": {"algorithm": "SHA2_256", "digest": base64.b64encode(bytes.fromhex(digest_hex)).decode()},
            "signature": {"content": base64.b64encode(sig_der).decode(),
                          "verifier": {"keyDetails": "PKIX_ECDSA_P256_SHA_256",
                                       "publicKey": {"rawBytes": base64.b64encode(pub_der).decode()}}}}}},
            separators=(",", ":")).encode()
        self.bodies.append(body)
        self.leaves.append(hashlib.sha256(b"\x00" + body).hexdigest())
        idx, size = len(self.leaves) - 1, len(self.leaves)
        root = bytes.fromhex(merkle.root(self.leaves))
        note = f"{ORIGIN}\n{size}\n{base64.b64encode(root).decode()}\n"
        pubraw = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        kid = hashlib.sha256(ORIGIN.encode() + b"\n\x01" + pubraw).digest()[:4]
        sig = base64.b64encode(kid + self.key.sign(note.encode())).decode()
        return {"logIndex": str(idx), "kindVersion": {"kind": "hashedrekord", "version": "0.0.2"},
                "inclusionProof": {"logIndex": str(idx), "rootHash": base64.b64encode(root).decode(), "treeSize": str(size),
                                   "hashes": [base64.b64encode(bytes.fromhex(x)).decode() for x in merkle.path(self.leaves, idx)],
                                   "checkpoint": {"envelope": note + "\n\u2014 " + ORIGIN + " " + sig + "\n"}},
                "canonicalizedBody": base64.b64encode(body).decode()}


class FakeTransport:
    """tlog.RekorClient's transport for tests: posts to a FakeRekor instead of the network."""

    def __init__(self, rekor):
        self.rekor = rekor

    def __call__(self, url, request_json, timeout):
        req = request_json["hashedRekordRequestV002"]
        return self.rekor.submit(base64.b64decode(req["digest"]).hex(), base64.b64decode(req["signature"]["content"]),
                                 base64.b64decode(req["signature"]["verifier"]["publicKey"]["rawBytes"]))


def log_entry(log_key, rekor_spki, url="https://log-test.rekor.example"):
    return {"purpose": "rekor-entries", "alg": "ecdsa-p256", "public": base64.b64encode(spki(log_key.public_key())).decode(),
            "log": {"url": url, "origin": ORIGIN, "key": base64.b64encode(rekor_spki).decode()},
            "valid_from": "2026-01-01T00:00:00Z", "valid_to": None}


def stack(rekor=None, client=None, listed=True, configured=True):
    """A witness with a notary, and (unless configured=False) a log key on the signer and a Rekor client on the sealer."""
    rekor = rekor or FakeRekor()
    log_key = ec.generate_private_key(ec.SECP256R1())
    clock = h.Clock()
    if client is None and configured:
        client = tlog.RekorClient("https://log-test.rekor.example", tlog.log_key_from_spki(ORIGIN, rekor.spki),
                                  transport=FakeTransport(rekor))
    s = h.Stack(clock=clock, config_overrides={"notary": FakeNotary(clock), "batch_interval_s": 3600, "tlog": client},
                log_keys=[log_entry(log_key, rekor.spki)] if listed else None,
                tlog_key=log_key if configured else None)
    return s, rekor, log_key


def check(s, n=0):
    """One public quote check. Equal bytes give the same record id: pass a different `n` for a new record."""
    src = b"The witness is not a judge of truth." + (f" ({n})".encode() if n else b"")
    code, out, _ = s.witness_call(request(claim("quote.in-source", {"quote": "not a judge"}),
                                          [obj_item("source", src, name="s.txt")], "public"))
    assert code == 200, out
    return out


def seal_after_batch(s, out):
    s.clock.advance(3601)
    s.witness.sealer.tick()
    code, seal, _ = s.call("GET", f"/v1/records/{out['record_id']}/seal")
    assert code == 200, seal
    return seal


class KeyList(unittest.TestCase):
    def test_the_log_key_is_listed_with_its_purpose(self):
        s, rekor, log_key = stack()
        try:
            pred = json.loads(base64.b64decode(s.storage.latest_key_list()["envelope"]["payload"]))["predicate"]
            self.assertEqual(len(pred["log_keys"]), 1)
            k = pred["log_keys"][0]
            self.assertEqual((k["purpose"], k["alg"]), ("rekor-entries", "ecdsa-p256"))
            self.assertEqual(base64.b64decode(k["public"]), spki(log_key.public_key()))
            self.assertEqual(k["log"]["origin"], ORIGIN)
        finally:
            s.close()

    def test_a_bad_log_keys_entry_is_refused(self):
        good = log_entry(ec.generate_private_key(ec.SECP256R1()), FakeRekor().spki)
        for bad in ([dict(good, purpose="anything")], [dict(good, alg="ed25519")], [dict(good, extra=1)],
                    [dict(good, public="not base64!")], [dict(good, log=dict(good["log"], url="http://x"))],
                    [dict(good, valid_to="2025-01-01T00:00:00Z")], [good] * 17):
            with self.assertRaises(signer.Refused, msg=str(bad)[:80]):
                signer.check_log_keys(bad)

    def test_a_rotation_carries_the_log_keys_over(self):
        st = h.Stack(serve=False, log_keys=[log_entry(ec.generate_private_key(ec.SECP256R1()), FakeRekor().spki)])
        try:
            env = signer.keylist_rotate(st.storage, st.seed, st.key_id, h.seed(2), "witness:test:2026b", st.witness_id,
                                        clock=st.clock)
            pred = json.loads(base64.b64decode(env["payload"]))["predicate"]
            self.assertEqual(len(pred["log_keys"]), 1)
        finally:
            st.close()


class SignerOp(unittest.TestCase):
    def test_tlog_sign_signs_only_its_own_headers_with_a_listed_key(self):
        s, rekor, log_key = stack()
        try:
            hdr = {"witness": "witness:test", "batch_id": "b" * 64, "root": "a" * 64, "size": 1,
                   "opened_at": "2026-12-01T00:00:00Z", "closed_at": "2026-12-01T01:00:00Z", "interval_s": 3600,
                   "key_id": s.key_id, "anchoring": "public"}
            signed = s.core.sign(sealer_mod.BATCH_TYPE, hdr)
            full = dict(hdr, sig=signed["sig"])
            out = s.signer.tlog_sign(full)
            digest = hashlib.sha256(jcs.canonical(full)).hexdigest()
            self.assertEqual(out["digest"], digest)
            log_key.public_key().verify(base64.b64decode(out["signature"]), bytes.fromhex(digest),
                                        ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            with self.assertRaises(signer.Refused):
                s.signer.tlog_sign(dict(full, size=2))  # its signature no longer holds
        finally:
            s.close()

    def test_an_unlisted_log_key_is_refused(self):
        s, rekor, log_key = stack(listed=False)
        try:
            hdr = {"witness": "witness:test", "batch_id": "c" * 64, "root": "a" * 64, "size": 1,
                   "opened_at": "2026-12-01T00:00:00Z", "closed_at": "2026-12-01T01:00:00Z", "interval_s": 3600,
                   "key_id": s.key_id, "anchoring": "public"}
            full = dict(hdr, sig=s.core.sign(sealer_mod.BATCH_TYPE, hdr)["sig"])
            with self.assertRaises(signer.Refused):
                s.signer.tlog_sign(full)
        finally:
            s.close()


class Sealing(unittest.TestCase):
    def test_a_batch_is_logged_and_its_entry_verifies(self):
        s, rekor, log_key = stack()
        try:
            seal = seal_after_batch(s, check(s))
            self.assertEqual(seal["state"], "anchored")
            t = seal["tlog"]
            self.assertEqual(t["state"], "logged")
            over = hashlib.sha256(jcs.canonical(seal["batch_header"])).hexdigest()
            ok, reasons, info = tlog.verify_entry(t["entry"], tlog.log_key_from_spki(ORIGIN, rekor.spki),
                                                  expect_digest_hex=over, expect_key_der=spki(log_key.public_key()))
            self.assertTrue(ok, reasons)
            self.assertEqual(rekor.calls, 1)
        finally:
            s.close()

    def test_a_batch_seals_normally_while_rekor_is_unreachable(self):
        port = socket.socket()
        port.bind(("127.0.0.1", 0))
        dead = f"https://127.0.0.1:{port.getsockname()[1]}"
        port.close()  # nothing listens there: every POST is refused
        rekor = FakeRekor()
        client = tlog.RekorClient(dead, tlog.log_key_from_spki(ORIGIN, rekor.spki), timeout_s=2)
        s, _, _ = stack(rekor=rekor, client=client)
        try:
            out = check(s)
            seal = seal_after_batch(s, out)
            self.assertEqual(seal["state"], "anchored")  # the Base/notary anchor is untouched
            self.assertEqual(seal["notary"]["status"], "landed")
            self.assertEqual(seal["tlog"]["state"], "failed")
            self.assertTrue(seal["tlog"]["reason"].startswith("unreachable"), seal["tlog"])
            self.assertEqual(seal["tlog"]["attempts"], 1)
        finally:
            s.close()

    def test_a_failed_entry_is_tried_again_on_a_later_tick(self):
        s, rekor, _ = stack()
        try:
            rekor.down = True
            out = check(s)
            self.assertEqual(seal_after_batch(s, out)["tlog"]["state"], "failed")
            rekor.down = False
            s.witness.sealer.tick()
            code, seal, _ = s.call("GET", f"/v1/records/{out['record_id']}/seal")
            self.assertEqual(seal["tlog"]["state"], "logged")
            self.assertEqual(rekor.calls, 2)
        finally:
            s.close()

    def test_an_answer_that_does_not_verify_is_not_kept(self):
        rekor = FakeRekor()
        other = FakeRekor()  # the client pins another log's key: the answer's checkpoint cannot verify
        client = tlog.RekorClient("https://x.example", tlog.log_key_from_spki(ORIGIN, other.spki), transport=FakeTransport(rekor))
        s, _, _ = stack(rekor=rekor, client=client)
        try:
            t = seal_after_batch(s, check(s))["tlog"]
            self.assertEqual(t["state"], "failed")
            self.assertIn("checkpoint-signature", t["reason"])
        finally:
            s.close()

    def test_without_a_client_the_seal_says_off(self):
        s, _, _ = stack(configured=False)
        try:
            self.assertEqual(seal_after_batch(s, check(s))["tlog"], {"state": "off"})
        finally:
            s.close()


class SilentLog:
    """trilix's #81 gate case: a Rekor that accepts every TCP connection and never sends a byte (not a closed port, which
    fails at once). Each client waits its full timeout."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.conns, self.stopped = [], False
        self.url = f"https://127.0.0.1:{self.sock.getsockname()[1]}"
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self.stopped:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.conns.append(c)  # held open, never written to

    def close(self):
        self.stopped = True
        self.sock.close()
        for c in self.conns:
            c.close()


def self_signed_for_localhost(tmp):
    """A throwaway certificate for 127.0.0.1 (its own CA), written as cert.pem and key.pem in tmp: the client trusts it through
    SSL_CERT_FILE, as trilix's H1 did, so the default transport runs with TLS verified."""
    import datetime
    import ipaddress
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    (tmp / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))
    return tmp / "cert.pem", tmp / "key.pem"


class TricklingLog:
    """trilix's #81 re-gate F1: a log over real TLS that answers a request one byte every 0.3 s never trips a per-read
    timeout. CPython already bounds the TLS handshake as a whole, so the trickle is in the HTTP answer after it."""

    def __init__(self, tmp, every_s=0.3):
        import ssl
        cert, key = self_signed_for_localhost(tmp)
        self.cert = cert
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.every_s, self.stopped, self.conns = every_s, False, []
        self.url = f"https://127.0.0.1:{self.sock.getsockname()[1]}"
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self.stopped:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.conns.append(c)
            threading.Thread(target=self._trickle, args=(c,), daemon=True).start()

    def _trickle(self, c):
        try:
            s = self.ctx.wrap_socket(c, server_side=True)
            self.conns.append(s)
            s.recv(65536)  # the request
            for b in b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" * 1000:
                if self.stopped:
                    return
                time.sleep(self.every_s)
                s.sendall(bytes([b]))
        except OSError:
            return

    def close(self):
        self.stopped = True
        self.sock.close()
        for c in self.conns:
            c.close()


class SubmitDeadline(unittest.TestCase):
    """trilix's #81 re-gate F1: urllib's timeout is per socket read, so a trickling log held one submit with no end (still
    blocked after 6 s with timeout_s=1). The default transport now has ONE deadline per submit: at timeout_s the socket is
    closed and the submit answers failed, unreachable, so the log round stops there (decision 273)."""

    def test_a_trickling_log_costs_one_timeout(self):
        import os
        import pathlib
        import tempfile
        log = TricklingLog(pathlib.Path(tempfile.mkdtemp(prefix="cw-trickle-")))
        self.addCleanup(log.close)
        old = os.environ.get("SSL_CERT_FILE")
        os.environ["SSL_CERT_FILE"] = str(log.cert)
        self.addCleanup(lambda: os.environ.pop("SSL_CERT_FILE") if old is None else os.environ.update(SSL_CERT_FILE=old))
        client = tlog.RekorClient(log.url, tlog.log_key_from_spki(ORIGIN, spki(Ed25519PrivateKey.generate().public_key())),
                                  timeout_s=1.0)
        out, t0 = {}, time.monotonic()
        th = threading.Thread(target=lambda: out.update(client.submit("ab" * 32, "c2ln", "cGs=")), daemon=True)
        th.start()
        th.join(4.0)
        self.assertFalse(th.is_alive(), "the submit was still blocked after 4 s with timeout_s=1")
        self.assertLess(time.monotonic() - t0, 3.0)
        self.assertEqual(out.get("state"), "failed")
        self.assertTrue(out.get("reason", "").startswith("unreachable"), out)

    def test_a_slow_lookup_does_not_lose_the_deadline(self):
        """trilix's #81 H7: the watchdog fired while getaddrinfo was still running (conn.sock None), shut nothing and never
        fired again, so the trickle after it had no deadline (still blocked after 6 s). The deadline must hold anyway."""
        import os
        import pathlib
        import tempfile
        from unittest import mock
        log = TricklingLog(pathlib.Path(tempfile.mkdtemp(prefix="cw-trickle-")))
        self.addCleanup(log.close)
        old = os.environ.get("SSL_CERT_FILE")
        os.environ["SSL_CERT_FILE"] = str(log.cert)
        self.addCleanup(lambda: os.environ.pop("SSL_CERT_FILE") if old is None else os.environ.update(SSL_CERT_FILE=old))
        real = socket.getaddrinfo

        def slow(*a, **k):
            time.sleep(1.3)
            return real(*a, **k)

        client = tlog.RekorClient(log.url, tlog.log_key_from_spki(ORIGIN, spki(Ed25519PrivateKey.generate().public_key())),
                                  timeout_s=1.0)
        out, t0 = {}, time.monotonic()

        def go():
            with mock.patch("socket.getaddrinfo", slow):
                out.update(client.submit("ab" * 32, "c2ln", "cGs="))

        th = threading.Thread(target=go, daemon=True)
        th.start()
        th.join(5.0)
        self.assertFalse(th.is_alive(), "the submit was still blocked after 5 s: the deadline was lost in the lookup")
        self.assertLess(time.monotonic() - t0, 3.5)
        self.assertEqual(out.get("state"), "failed")
        self.assertTrue(out.get("reason", "").startswith("unreachable"), out)

    def test_a_silent_log_still_costs_one_timeout(self):
        log = SilentLog()
        self.addCleanup(log.close)
        client = tlog.RekorClient(log.url, tlog.log_key_from_spki(ORIGIN, spki(Ed25519PrivateKey.generate().public_key())),
                                  timeout_s=1.0)
        t0 = time.monotonic()
        out = client.submit("ab" * 32, "c2ln", "cGs=")
        self.assertLess(time.monotonic() - t0, 3.0)
        self.assertEqual(out["state"], "failed")
        self.assertTrue(out["reason"].startswith("unreachable"), out)


def wait_for(fn, within_s):
    end = time.monotonic() + within_s
    while time.monotonic() < end:
        if fn():
            return True
        time.sleep(0.02)
    return bool(fn())


class LogThread(unittest.TestCase):
    """trilix's #81 FAIL (f7d99902): the log submission ran inside the sealer tick under its lock, so a log that answers nothing
    held every close and notary call for (batches + retries) x timeout. The fix (trilix's option a): the sealer only marks a
    closed public batch {state: pending}; its own thread ("tlog", like "ndim") submits pending and failed entries under its own
    lock, and the sealer tick never calls Rekor."""

    def test_a_silent_log_never_holds_the_sealer(self):
        log = SilentLog()
        rekor = FakeRekor()
        timeout = 4.0
        client = tlog.RekorClient(log.url, tlog.log_key_from_spki(ORIGIN, rekor.spki), timeout_s=timeout)
        s, _, _ = stack(rekor=rekor, client=client)
        try:
            s.witness.sealer.start(poll_s=0.05)
            ids = set()
            for n in (1, 2):  # the second batch closes while the log thread still waits on the first entry
                out = check(s, n)
                ids.add(out["record_id"])
                s.clock.advance(3601)
                t0 = time.monotonic()

                def anchored():
                    code, seal, _ = s.call("GET", f"/v1/records/{out['record_id']}/seal")
                    return code == 200 and seal.get("state") == "anchored"
                self.assertTrue(wait_for(anchored, timeout / 4), "the batch did not close and notarize within a quarter "
                                                                 "of one log timeout")
                self.assertLess(time.monotonic() - t0, timeout / 2)
            self.assertEqual(len(ids), 2)
            code, seal, _ = s.call("GET", f"/v1/records/{out['record_id']}/seal")
            self.assertIn(seal["tlog"]["state"], ("pending", "failed"))
        finally:
            s.witness.sealer.stop()
            log.close()
            s.close()

    def test_a_closed_batch_waits_for_the_log_round(self):
        s, rekor, _ = stack()
        try:
            out = check(s)
            s.clock.advance(3601)
            s.witness.sealer.tick(tlog=False)
            code, seal, _ = s.call("GET", f"/v1/records/{out['record_id']}/seal")
            self.assertEqual(seal["state"], "anchored")
            self.assertEqual(seal["tlog"], {"state": "pending"})
            self.assertEqual(rekor.calls, 0)
            s.witness.sealer.tlog_tick()  # also what a restart does: the pending mark is in storage
            code, seal, _ = s.call("GET", f"/v1/records/{out['record_id']}/seal")
            self.assertEqual(seal["tlog"]["state"], "logged")
            self.assertEqual(rekor.calls, 1)
        finally:
            s.close()

    def test_a_down_log_costs_one_attempt_per_round(self):
        s, rekor, _ = stack()
        try:
            first = check(s, 1)
            s.clock.advance(3601)
            s.witness.sealer.tick(tlog=False)
            second = check(s, 2)
            s.clock.advance(3601)
            s.witness.sealer.tick(tlog=False)
            rekor.down = True
            s.witness.sealer.tlog_tick()
            self.assertEqual(rekor.calls, 1)  # unreachable: the round stops, the other entry is not spent on a dead log
            states = sorted(s.call("GET", f"/v1/records/{o['record_id']}/seal")[1]["tlog"]["state"] for o in (first, second))
            self.assertEqual(states, ["failed", "pending"])
            rekor.down = False
            s.witness.sealer.tlog_tick()
            for o in (first, second):
                self.assertEqual(s.call("GET", f"/v1/records/{o['record_id']}/seal")[1]["tlog"]["state"], "logged")
        finally:
            s.close()

    def test_a_batch_closed_without_a_client_is_never_submitted(self):
        s, rekor, _ = stack()
        try:
            client, s.witness.cfg.tlog = s.witness.cfg.tlog, None
            out = check(s)
            s.clock.advance(3601)
            s.witness.sealer.tick()
            s.witness.cfg.tlog = client  # e.g. a batch from before decision 273, then the log is configured
            s.witness.sealer.tick()
            self.assertEqual(rekor.calls, 0)
            self.assertEqual(s.call("GET", f"/v1/records/{out['record_id']}/seal")[1]["tlog"], {"state": "off"})
        finally:
            s.close()

    def test_the_sealer_tick_never_calls_the_log_while_the_log_round_runs(self):
        s, rekor, _ = stack()
        try:
            check(s)
            s.clock.advance(3601)
            with s.witness.sealer.tlog_lock:  # a log round in progress (e.g. waiting on a silent Rekor)
                done = []
                t = threading.Thread(target=lambda: done.append(s.witness.sealer.tick(ndim=False, tlog=False)))
                t.start()
                t.join(2)
                self.assertTrue(done and done[0], "the sealer tick waited on the log round")
            self.assertEqual(rekor.calls, 0)
        finally:
            s.close()


class Settings(unittest.TestCase):
    def test_the_client_comes_from_the_environment_or_is_off(self):
        self.assertIsNone(tlog.from_env({}))
        key = base64.b64encode(FakeRekor().spki).decode()
        c = tlog.from_env({"WITNESS_REKOR_URL": "https://log2025-1.rekor.sigstore.dev", "WITNESS_REKOR_ORIGIN": ORIGIN,
                           "WITNESS_REKOR_LOG_KEY": key})
        self.assertEqual((c.url, c.origin, c.timeout_s), ("https://log2025-1.rekor.sigstore.dev", ORIGIN, 30.0))

    def test_a_half_configured_log_refuses_to_start(self):
        key = base64.b64encode(FakeRekor().spki).decode()
        for env in ({"WITNESS_REKOR_URL": "https://x.example"},
                    {"WITNESS_REKOR_URL": "http://x.example", "WITNESS_REKOR_ORIGIN": ORIGIN, "WITNESS_REKOR_LOG_KEY": key},
                    {"WITNESS_REKOR_URL": "https://x.example", "WITNESS_REKOR_ORIGIN": ORIGIN, "WITNESS_REKOR_LOG_KEY": "AAAA"},
                    {"WITNESS_REKOR_URL": "https://x.example", "WITNESS_REKOR_ORIGIN": ORIGIN, "WITNESS_REKOR_LOG_KEY": key,
                     "WITNESS_REKOR_TIMEOUT_S": "5"}):
            with self.assertRaises(ValueError, msg=str(env)):
                tlog.from_env(env)

    def test_the_signer_reads_a_p256_key_and_refuses_another(self):
        import os
        import tempfile
        d = tempfile.mkdtemp(prefix="cw-tlogkey-")
        good, bad = os.path.join(d, "good.pem"), os.path.join(d, "bad.pem")
        nopem = serialization.NoEncryption()
        with open(good, "wb") as f:
            f.write(ec.generate_private_key(ec.SECP256R1()).private_bytes(serialization.Encoding.PEM,
                                                                          serialization.PrivateFormat.PKCS8, nopem))
        with open(bad, "wb") as f:
            f.write(ec.generate_private_key(ec.SECP384R1()).private_bytes(serialization.Encoding.PEM,
                                                                          serialization.PrivateFormat.PKCS8, nopem))
        self.assertEqual(signer.read_tlog_key(good).curve.name, "secp256r1")
        self.assertIsNone(signer.read_tlog_key(""))
        self.assertIsNone(signer.read_tlog_key(os.path.join(d, "absent.pem")))
        with self.assertRaises(SystemExit):
            signer.read_tlog_key(bad)

    def test_a_running_signer_rotation_sets_the_log_keys(self):
        st = h.Stack(serve=False)
        try:
            core = signer.SignerCore(st.seed, st.key_id, st.witness_id, st.storage, clock=st.clock, wrap_key=b"W" * 32)
            entry = log_entry(ec.generate_private_key(ec.SECP256R1()), FakeRekor().spki)
            out = signer.LocalSignerClient(core).rotate("add the log key", False, None, [entry])
            pred = json.loads(base64.b64decode(out["key_list"]["payload"]))["predicate"]
            self.assertEqual(pred["log_keys"], [entry])
            with self.assertRaises(signer.Refused):
                signer.LocalSignerClient(core).rotate(None, False, None, [dict(entry, purpose="x")])
        finally:
            st.close()


class WitnessVerify(unittest.TestCase):
    def run_verify(self, s, out, seal):
        import pathlib
        import tempfile
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-tlog-"))
        (d / "a.json").write_text(json.dumps(out))
        (d / "seal.json").write_text(json.dumps(seal))
        code, wk, _ = s.call("GET", "/.well-known/witness.json", key=None)
        (d / "keys.json").write_text(json.dumps(wk["key_list"]))
        buf = io.StringIO()
        rc = verify.main(["--envelope", str(d / "a.json"), "--keys", str(d / "keys.json"), "--seal", str(d / "seal.json")],
                         out=buf)
        return rc, buf.getvalue()

    def test_a_logged_entry_passes_offline(self):
        s, rekor, _ = stack()
        try:
            out = check(s)
            rc, text = self.run_verify(s, out, seal_after_batch(s, out))
            self.assertIn("PASS tlog:", text)
            self.assertNotIn("FAIL", text)
        finally:
            s.close()

    def test_a_tampered_checkpoint_fails(self):
        s, rekor, _ = stack()
        try:
            out = check(s)
            seal = seal_after_batch(s, out)
            ck = seal["tlog"]["entry"]["checkpoint"]
            seal["tlog"]["entry"]["checkpoint"] = ck.replace(f"{ORIGIN}\n1\n", f"{ORIGIN}\n2\n", 1)
            rc, text = self.run_verify(s, out, seal)
            self.assertNotEqual(rc, 0)
            self.assertIn("FAIL tlog:", text)
            self.assertIn("checkpoint-signature", text)
        finally:
            s.close()

    def test_a_failed_entry_is_a_note_not_a_failure(self):
        s, rekor, _ = stack()
        try:
            rekor.down = True
            out = check(s)
            rc, text = self.run_verify(s, out, seal_after_batch(s, out))
            self.assertIn("NOTE tlog:", text)
            self.assertNotIn("FAIL tlog", text)
        finally:
            s.close()


if __name__ == "__main__":
    unittest.main()
