import unittest

from inspection_rules.models import Resource, Rule, RuleSetVersion, Selector


class SelectorTests(unittest.TestCase):
    def test_empty_selector_matches_everything(self):
        sel = Selector.create()
        self.assertTrue(sel.matches(Resource("r1", resource_type="vm")))

    def test_all_conditions_are_and(self):
        sel = Selector.create(resource_types=["vm"], tags={"env": "prod"}, attributes={"tier": "gold"})
        ok = Resource("r1", "vm", tags={"env": "prod"}, attributes={"tier": "gold"})
        wrong_type = Resource("r2", "db", tags={"env": "prod"}, attributes={"tier": "gold"})
        wrong_tag = Resource("r3", "vm", tags={"env": "dev"}, attributes={"tier": "gold"})
        wrong_attr = Resource("r4", "vm", tags={"env": "prod"}, attributes={"tier": "silver"})
        self.assertTrue(sel.matches(ok))
        self.assertFalse(sel.matches(wrong_type))
        self.assertFalse(sel.matches(wrong_tag))
        self.assertFalse(sel.matches(wrong_attr))

    def test_selector_roundtrip(self):
        sel = Selector.create(resource_types=["vm", "db"], tags={"a": "b"})
        again = Selector.from_dict(sel.to_dict())
        self.assertEqual(again, sel)


class RuleTests(unittest.TestCase):
    def test_fingerprint_ignores_severity_and_description(self):
        old = Rule.create("R", "max_value", {"attribute": "cpu", "limit": 80}, severity="medium")
        new = Rule.create(
            "R", "max_value", {"attribute": "cpu", "limit": 80}, severity="critical", description="big change"
        )
        self.assertEqual(old.semantic_fingerprint(), new.semantic_fingerprint())
        self.assertNotEqual(old.definition_fingerprint(), new.definition_fingerprint())

    def test_param_or_scope_change_changes_semantic_fingerprint(self):
        old = Rule.create("R", "max_value", {"attribute": "cpu", "limit": 80})
        tighter = Rule.create("R", "max_value", {"attribute": "cpu", "limit": 70})
        wider = Rule.create(
            "R", "max_value", {"attribute": "cpu", "limit": 80},
            selector=Selector.create(tags={"env": "prod"}),
        )
        self.assertNotEqual(old.semantic_fingerprint(), tighter.semantic_fingerprint())
        self.assertNotEqual(old.semantic_fingerprint(), wider.semantic_fingerprint())

    def test_unknown_kind_and_params_rejected(self):
        with self.assertRaises(ValueError):
            Rule.create("R", "not_a_kind", {})
        with self.assertRaises(ValueError):
            Rule.create("R", "max_value", {"attribute": "cpu"})  # missing limit
        with self.assertRaises(ValueError):
            Rule.create("R", "max_value", {"attribute": "cpu", "limit": 1, "extra": 2})
        with self.assertRaises(ValueError):
            Rule.create("R", "required_tag", {"tag": ""})

    def test_version_rejects_duplicate_rules_and_sorts(self):
        r1 = Rule.create("R-B", "exists", {"attribute": "a"})
        r2 = Rule.create("R-A", "exists", {"attribute": "a"})
        version = RuleSetVersion("v1", 1, None, "initial", None, "t", "n", (r1, r2))
        self.assertEqual([r.rule_id for r in version.rules], ["R-A", "R-B"])
        with self.assertRaises(ValueError):
            RuleSetVersion("v2", 2, "v1", "extend", None, "t", "n", (r1, r1))


class ResourceTests(unittest.TestCase):
    def test_resource_validates_id(self):
        with self.assertRaises(ValueError):
            Resource("")


if __name__ == "__main__":
    unittest.main()
