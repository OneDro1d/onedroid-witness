"""The public resolver falls back to TCP when UDP gets no reply (dev, 4 Dec 2026), written before the fix.

On the AKS node aks-user-18126485-vmss000000, UDP to port 53 of 1.1.1.1, 8.8.8.8, 9.9.9.9 and 208.67.222.222 timed out from
the fetcher pod while TCP to the same servers answered in 3 to 70 ms. PublicResolver asked over UDP only (TCP only for a
truncated answer), so every capture on that node was `unreachable` `host-not-found`, bsky.app and example.com alike.

The rules:
- UDP gets a short wait (udp_try, 1 s); no reply in that time, or a socket error, asks the SAME server over TCP before
  the next server.
- Once UDP has had no reply, the resolver asks over TCP only for the rest of its life (one capture), so a page with many
  hosts pays the UDP wait once, not per host and record type.
- A UDP reply that does not check out (wrong id or question) is still not trusted and is not a reason to switch.
"""
import socket

import pytest

from conftest import FIXTURE_IP
from test_acceptance_fixes import _dns, _question, dns_reply


class LossyDNS:
    """udp_exchange / tcp_exchange stand-ins where UDP is dropped (or refused) and TCP answers; records every call."""

    def __init__(self, table, udp_error=socket.timeout, tcp_dead=()):
        self.table, self.udp_error, self.tcp_dead = table, udp_error, set(tcp_dead)
        self.calls = []

    def udp(self, server, packet, timeout):
        name, qtype, _ = _question(packet)
        self.calls.append(("udp", server, name, qtype, timeout))
        if self.udp_error is None:
            return dns_reply(packet, self.table)
        raise self.udp_error("timed out")

    def tcp(self, server, packet, timeout):
        name, qtype, _ = _question(packet)
        self.calls.append(("tcp", server, name, qtype, timeout))
        if server in self.tcp_dead:
            raise socket.timeout("timed out")
        return dns_reply(packet, self.table)

    def transports(self):
        return [c[0] for c in self.calls]


def test_udp_dropped_the_same_server_answers_over_tcp():
    dns = _dns()
    fake = LossyDNS({"ok.test": [FIXTURE_IP, "2001:db8::1"]})
    r = dns.PublicResolver(["1.1.1.1", "8.8.8.8"], udp=fake.udp, tcp=fake.tcp)
    assert r("ok.test") == [FIXTURE_IP, "2001:db8::1"]
    assert ("tcp", "1.1.1.1", "ok.test", 1) in [c[:4] for c in fake.calls]
    assert ("tcp", "1.1.1.1", "ok.test", 28) in [c[:4] for c in fake.calls]
    assert all(c[1] == "1.1.1.1" for c in fake.calls)  # the second server is not needed


@pytest.mark.parametrize("err", [ConnectionRefusedError, OSError])
def test_udp_socket_error_also_asks_over_tcp(err):
    dns = _dns()
    fake = LossyDNS({"ok.test": [FIXTURE_IP]}, udp_error=err)
    r = dns.PublicResolver(["1.1.1.1"], udp=fake.udp, tcp=fake.tcp)
    assert r("ok.test") == [FIXTURE_IP]


def test_after_one_udp_timeout_every_later_query_goes_over_tcp():
    dns = _dns()
    fake = LossyDNS({"a.test": [FIXTURE_IP], "b.test": [FIXTURE_IP], "c.test": [FIXTURE_IP]})
    r = dns.PublicResolver(["1.1.1.1"], udp=fake.udp, tcp=fake.tcp)
    for host in ("a.test", "b.test", "c.test"):
        assert r(host) == [FIXTURE_IP]
    assert r.txt("_atproto.a.test") == []
    assert fake.transports().count("udp") == 1  # the UDP wait is paid once per resolver


def test_the_udp_wait_is_short_and_the_lookup_fits_the_budget():
    dns = _dns()
    fake = LossyDNS({"ok.test": [FIXTURE_IP]})
    r = dns.PublicResolver(["1.1.1.1", "8.8.8.8"], udp=fake.udp, tcp=fake.tcp)
    r("ok.test")
    udp_waits = [c[4] for c in fake.calls if c[0] == "udp"]
    assert udp_waits and max(udp_waits) <= 1.0
    assert sum(udp_waits) < r.timeout / 2  # UDP never eats the budget TCP needs for A and AAAA


def test_tcp_dead_too_moves_to_the_next_server_over_tcp():
    dns = _dns()
    fake = LossyDNS({"ok.test": [FIXTURE_IP]}, tcp_dead={"1.1.1.1"})
    r = dns.PublicResolver(["1.1.1.1", "8.8.8.8"], udp=fake.udp, tcp=fake.tcp)
    assert r("ok.test") == [FIXTURE_IP]
    assert ("tcp", "8.8.8.8", "ok.test", 1) in [c[:4] for c in fake.calls]


def test_a_working_udp_never_touches_tcp():
    dns = _dns()
    fake = LossyDNS({"ok.test": [FIXTURE_IP]}, udp_error=None)
    r = dns.PublicResolver(["1.1.1.1"], udp=fake.udp, tcp=fake.tcp)
    assert r("ok.test") == [FIXTURE_IP]
    assert r("ok.test") == [FIXTURE_IP]
    assert set(fake.transports()) == {"udp"}


def test_a_truncated_answer_over_tcp_is_refused_and_the_next_server_is_asked():
    """trilix's mutant D6 on #44: a reply still truncated over TCP is not used (DNSError "truncated over tcp"); the
    resolver moves to the next server."""
    dns = _dns()
    calls = []

    def udp(server, packet, timeout):
        calls.append(("udp", server))
        return dns_reply(packet, {"ok.test": [FIXTURE_IP]}, tc=True)

    def tcp(server, packet, timeout):
        calls.append(("tcp", server))
        return dns_reply(packet, {"ok.test": [FIXTURE_IP]}, tc=(server == "1.1.1.1"))

    r = dns.PublicResolver(["1.1.1.1", "8.8.8.8"], udp=udp, tcp=tcp)
    assert r("ok.test") == [FIXTURE_IP]
    assert ("tcp", "8.8.8.8") in calls
    with pytest.raises(OSError) as e:
        dns.PublicResolver(["1.1.1.1"], udp=udp, tcp=tcp)("ok.test")
    assert "truncated over tcp" in str(e.value)


def test_a_mismatched_udp_reply_is_not_trusted_and_does_not_switch_to_tcp():
    dns = _dns()
    calls = []

    def wrong_id(server, packet, timeout):
        calls.append(("udp", server))
        return b"\x00\x00" + dns_reply(packet, {"ok.test": [FIXTURE_IP]})[2:]

    def tcp(server, packet, timeout):
        calls.append(("tcp", server))
        return dns_reply(packet, {"ok.test": [FIXTURE_IP]})

    with pytest.raises(OSError):
        dns.PublicResolver(["1.1.1.1"], udp=wrong_id, tcp=tcp)("ok.test")
    assert ("tcp", "1.1.1.1") not in calls
