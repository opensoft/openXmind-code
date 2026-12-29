import copy
import unittest

from openxmind import plan
from openxmind.__main__ import example

RULE = dict(seat="policy", predicate="rule_touches_security_posture",
            input_contract="rule_facts", parameters={"security_surfaces": ["policy/**"]})


class PlannerTests(unittest.TestCase):
    def setUp(self):
        self.review = example()["review"]
        self.api = self.review["conditions"][0]
        self.facts = self.review["facts"]["pr_facts"]

    def test_order_repetition_and_explanation(self):
        self.review["conditions"] += [RULE, self.api, RULE | {"seat": "owner"},
                                      RULE | {"parameters": {"security_surfaces": ["other"]}}]
        self.review["facts"]["rule_facts"] = {"rule_touched_paths": ["policy/key.yaml"]}
        original = copy.deepcopy(self.review)
        result = plan(self.review)
        self.assertEqual(result["required_seats"], ["owner", "api", "policy"])
        self.assertEqual([c["held"] for c in result["conditions"]], [True] * 4 + [False])
        self.assertEqual(result["effects"], 0)
        self.assertEqual(self.review, original)
        self.assertNotIn("policy/key.yaml", str(result))

    def test_standing_only(self):
        self.assertEqual(plan(dict(standing_seats=["owner"], conditions=[], facts={})),
                         dict(required_seats=["owner"], conditions=[], effects=0))

    def test_rename_and_tree_boundary(self):
        for paths, held in [(["api/old", "new"], True), (["a", "api/new"], True),
                            (["api"], False), (["api2/code"], False)]:
            self.facts["changed_paths"] = paths
            self.assertIs(plan(self.review)["conditions"][0]["held"], held)

    def test_no_fabricated_fact_or_decision(self):
        for change in [dict(facts={}), dict(held=True), dict(required_seats=["other"]),
                       dict(conditions=[self.api | {"held": False}]),
                       dict(conditions=[self.api | {"predicate": "unknown"}]),
                       dict(conditions=[self.api | {"input_contract": "rule_facts"}])]:
            with self.assertRaises(ValueError):
                plan(self.review | change)

    def test_incomplete_observations(self):
        for change in [dict(changed_files_total=2), dict(changed_files_total=True),
                       dict(changed_paths_entry_count=0), dict(changed_paths=[]),
                       dict(changed_paths=["x", "y", "z"]), dict(changed_paths=["a", "a"]),
                       dict(changed_paths=["b", "a"]), dict(changed_paths=["../api"]),
                       dict(changed_paths=["x//a"]), dict(changed_paths=["é" * 2049]),
                       dict(changed_paths=["/a"]), dict(changed_paths=["a\n"])]:
            facts = {"pr_facts": self.facts | change}
            with self.assertRaises(ValueError):
                plan(self.review | {"facts": facts})

    def test_pattern_limits_and_bare_directory(self):
        for patterns in [[], ["x"] * 257, ["api/*"], ["api"], [".."], ["a?b"], ["./x"]]:
            self.api["parameters"]["protected_paths"] = patterns
            with self.assertRaises(ValueError):
                plan(self.review)

    def test_exact_and_tree_matches_preserve_late_refusal(self):
        params = self.api["parameters"]
        params["protected_paths"] = ["a", "api/item.py"]
        self.assertTrue(plan(self.review)["conditions"][0]["held"])
        for match in ("api/item.py", "api/**"):
            params["protected_paths"] = [match, "api"]
            with self.assertRaisesRegex(ValueError, "predicate_parameters_malformed"):
                plan(self.review)

    def test_full_listing(self):
        self.facts.update(changed_files_total=3000, changed_paths_entry_count=3000,
                          changed_paths=[f"item/{i:04}" for i in range(6000)])
        self.api["parameters"]["protected_paths"] = [f"no/{i}" for i in range(255)] + ["item/5999"]
        self.review["conditions"] = [self.api] * 64
        self.assertEqual(plan(self.review)["required_seats"], ["owner", "api"])

    def test_roster_limits(self):
        for seats in ([""], ["a", "a"], ["b c"], [str(i) for i in range(64)]):
            with self.assertRaises(ValueError):
                plan(self.review | {"standing_seats": seats})
        with self.assertRaisesRegex(ValueError, "roster_empty"):
            plan(dict(standing_seats=[], conditions=[], facts={}))
        with self.assertRaises(ValueError):
            plan(self.review | {"conditions": [self.api] * 65})

    def test_unbound_only_fails_when_held(self):
        self.api["seat"] = None
        with self.assertRaisesRegex(ValueError, "condition_seat_unbound"):
            plan(self.review)
        self.facts["changed_paths"] = ["other"]
        self.assertEqual(plan(self.review)["required_seats"], ["owner"])
