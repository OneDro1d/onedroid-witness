"""No free allowance (Michal's rule of 8 Dec 2026, Slack C0C2V4LADEK 1796725275.658049; README_CLAIM decision 265): people
get a credit balance on signup and every service is billed against it; there is no "N free a day". Every fresh observation
is charged the observation price (5) from credits, the first of the day as the 51st, on an own model key as on credits;
reuse stays free. GET /v1/price and /v1/methods publish no free allowance, and answers carry no free_left_today. A 0-credit
account is refused by the BFF's hold (402 insufficient_credits), never served a free observation: the witness never sees
balances, so that half is pinned in onedroid-bus."""
import json
import pathlib
import unittest

from claim_witness import __main__ as main_mod
from claim_witness import service
from tests_claim.fakefetch import page, stack, url_item
from tests_claim.helpers import claim, request

U = "https://charged.example/p"
KEY_A = "dev-key-a-0123456789abcdef"
KEY_B = "dev-key-b-0123456789abcdef"
OWN_KEY = "sk-or-v1-test-own-0123456789abcdefOWNKEY"
HDR = {"X-Witness-Model-Key": OWN_KEY}
OBS = {"item": "observation", "credits": 5}


def live(url=U, billing=None, max_age=None, **opts):
    body = request(claim("page.live", {"url": url}), [url_item(url, max_age=max_age)], "public", **opts)
    if billing is not None:
        body["options"]["billing"] = billing
    return body


class Base(unittest.TestCase):
    def setUp(self):
        self.s, self.ff, self.sleeper = stack()
        self.ff.set(U, page())

    def tearDown(self):
        self.s.close()
        self.ff.close()

    def observe(self, billing=None, headers=None, key=KEY_A, **extra):
        body = {"url": U, "capture": "page", "visibility": "public"}
        if billing is not None:
            body["options"] = {"billing": billing}
        body.update(extra)
        return self.s.call("POST", "/v1/observe", body, key=key, headers=headers)


class EveryFreshObservationIsCharged(Base):
    def test_the_first_fresh_observation_of_the_day_costs_the_observation_price(self):
        code, out, _ = self.observe()
        self.assertEqual(code, 200, out)
        self.assertFalse(out["reused"])
        self.assertEqual(out["price"], {"credits": 5, "lines": [OBS], "fresh_observations": 1, "reused_observations": 0})

    def test_the_51st_costs_what_the_1st_costs(self):
        prices = [self.observe()[1]["price"]["credits"] for _ in range(51)]
        self.assertEqual(prices, [5] * 51)

    def test_every_account_pays_from_its_first(self):
        self.assertEqual(self.observe(key=KEY_A)[1]["price"]["credits"], 5)
        self.assertEqual(self.observe(key=KEY_B)[1]["price"]["credits"], 5)

    def test_a_check_with_a_fresh_url_pays_its_observation(self):
        code, out, _ = self.s.witness_call(live())
        self.assertEqual(code, 200, out)
        self.assertEqual(out["price"], {"credits": 5, "lines": [OBS], "fresh_observations": 1, "reused_observations": 0})

    def test_a_page_live_gone_confirmation_pays_both_fresh_observations(self):
        self.ff.set(U, page(b"<h1>Not found</h1>", status=404))
        code, out, _ = self.s.witness_call(live(wait=30))
        self.assertEqual(code, 200, out)
        self.assertEqual(out["price"]["fresh_observations"], 2)
        self.assertEqual((out["price"]["credits"], out["price"]["lines"]), (10, [OBS, OBS]))

    def test_reuse_is_still_free(self):
        code, first, _ = self.observe()
        self.assertEqual(code, 200, first)
        self.s.clock.advance(100)
        code, again, _ = self.observe(max_age=600)
        self.assertTrue(again["reused"])
        self.assertEqual(again["price"], {"credits": 0, "lines": [], "fresh_observations": 0, "reused_observations": 1})
        code, out, _ = self.s.witness_call(live(max_age=3600))
        self.assertEqual(code, 200, out)
        self.assertEqual(out["price"], {"credits": 0, "lines": [], "fresh_observations": 0, "reused_observations": 1})
        self.assertEqual(len(self.ff.calls), 1)


class OwnKeyObservationsAreCharged(Base):
    def test_an_own_key_observation_is_charged_in_credits(self):
        code, out, _ = self.observe(billing="own-key", headers=HDR)
        self.assertEqual(code, 200, out)
        self.assertEqual(out["anchoring"], "own")
        self.assertEqual(out["price"], {"credits": 5, "billing": "own-key", "lines": [OBS], "fresh_observations": 1,
                                        "reused_observations": 0})

    def test_the_51st_own_key_observation_of_a_day_is_charged_never_402(self):
        answers = [self.observe(billing="own-key", headers=HDR) for _ in range(51)]
        self.assertEqual([(code, out.get("error")) for code, out, _ in answers], [(200, None)] * 51)
        self.assertEqual([out["price"]["credits"] for _, out, _ in answers], [5] * 51)
        self.assertEqual(len(self.ff.calls), 51)

    def test_an_own_key_check_with_a_fresh_url_pays_its_observation(self):
        code, out, _ = self.s.witness_call(live(billing="own-key"), headers=HDR)
        self.assertEqual(code, 200, out)
        self.assertEqual(out["price"], {"credits": 5, "billing": "own-key", "lines": [OBS], "fresh_observations": 1,
                                        "reused_observations": 0})

    def test_an_own_key_check_past_50_fresh_observations_is_served(self):
        for _ in range(50):
            self.assertEqual(self.observe(billing="own-key", headers=HDR)[0], 200)
        self.s.clock.advance(5)
        code, out, _ = self.s.witness_call(live(billing="own-key"), headers=HDR)
        self.assertEqual((code, out.get("error")), (200, None), out)
        self.assertEqual(out["price"]["credits"], 5)

    def test_an_own_key_reuse_is_still_free(self):
        self.assertEqual(self.observe(billing="own-key", headers=HDR)[0], 200)
        self.s.clock.advance(100)
        code, out, _ = self.observe(billing="own-key", headers=HDR, max_age=600)
        self.assertTrue(out["reused"])
        self.assertEqual(out["price"], {"credits": 0, "billing": "own-key", "lines": [], "fresh_observations": 0,
                                        "reused_observations": 1})


class NothingPublishesAnAllowance(Base):
    def test_the_price_list_names_no_free_allowance(self):
        code, pl, _ = self.s.call("GET", "/v1/price", key=None)
        self.assertEqual(code, 200, pl)
        self.assertEqual(pl["observation"], 5)
        self.assertNotIn("free_observations_per_day", pl)
        # the only "free" left is the model rule: OpenRouter's free tiers (:free) are refused as model ids, not an allowance
        text = json.dumps(pl).lower().replace("free tiers (:free", "")
        self.assertNotIn("free", text)

    def test_the_methods_registry_names_only_the_observation_price(self):
        code, reg, _ = self.s.call("GET", "/v1/methods", key=None)
        self.assertEqual(code, 200, reg)
        self.assertEqual(reg["observations"], {"price": 5})

    def test_an_answer_carries_no_free_left_today(self):
        code, out, _ = self.observe()
        self.assertNotIn("free_left_today", out["price"])

    def test_the_config_has_no_allowance(self):
        cfg = service.Config(witness_id="w", attempt_key=b"A" * 32, master_key=b"M" * 32)
        self.assertFalse(hasattr(cfg, "free_observations_per_day"))
        self.assertEqual(cfg.observation_price, 5)

    def test_the_api_reads_no_allowance_setting(self):
        src = pathlib.Path(main_mod.__file__).read_text()
        self.assertFalse("WITNESS_FREE_OBSERVATIONS_PER_DAY" in src, "claim_witness/__main__.py still reads the allowance")


class ObservationPriceFromEnv(unittest.TestCase):
    """The one observation price: WITNESS_OBSERVATION_PRICE when set, else the price list's `observation`. The API used to
    pass `or 5`, so a price list file's observation never applied."""

    def test_unset_leaves_the_price_list_in_charge(self):
        fn = getattr(main_mod, "observation_price_from_env", None)
        self.assertTrue(callable(fn), "claim_witness.__main__.observation_price_from_env")
        self.assertIsNone(fn({}))
        self.assertIsNone(fn({"WITNESS_OBSERVATION_PRICE": "  "}))
        self.assertEqual(fn({"WITNESS_OBSERVATION_PRICE": "7"}), 7)

    def test_a_price_list_observation_is_the_charge_when_the_env_is_unset(self):
        base = service.Config(witness_id="w", attempt_key=b"A" * 32, master_key=b"M" * 32).price
        cfg = service.Config(witness_id="w", attempt_key=b"A" * 32, master_key=b"M" * 32, price=dict(base, observation=7),
                             observation_price=None)
        self.assertEqual((cfg.observation_price, cfg.price["observation"]), (7, 7))


if __name__ == "__main__":
    unittest.main()
