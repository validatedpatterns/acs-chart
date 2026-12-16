"""Catch inherited privileges which RHACS rejects before operand deployment."""

import importlib.util
import unittest
from pathlib import Path
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "check_prerequisites", Path(__file__).resolve().parents[1] / "scripts/check_prerequisites.py"
)
prerequisites = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prerequisites)


class PrerequisiteTests(unittest.TestCase):
    def test_wildcard_and_named_resource_writes_are_detected(self):
        for group in ["*", "platform.stackrox.io"]:
            for resource in ["*", "centrals", "securedclusters"]:
                for verb in ["*", "create", "update", "patch", "delete", "deletecollection"]:
                    with self.subTest(group=group, resource=resource, verb=verb):
                        rule = {
                            "apiGroups": [group],
                            "resources": [resource],
                            "verbs": [verb],
                            "resourceNames": ["existing"],
                        }
                        self.assertEqual(prerequisites.unsafe_rules({"rules": [rule]}), [rule])

    def test_read_access_and_unrelated_permissions_are_allowed(self):
        for rule in [
            {"apiGroups": ["platform.stackrox.io"], "resources": ["centrals"], "verbs": ["get"]},
            {"apiGroups": ["apps"], "resources": ["*"], "verbs": ["*"]},
            {
                "apiGroups": ["config.stackrox.io"],
                "resources": ["securitypolicies"],
                "verbs": ["*"],
            },
        ]:
            self.assertFalse(prerequisites.unsafe_rules({"rules": [rule]}))
        self.assertFalse(prerequisites.unsafe_rules({"rules": None}))

    def test_check_fails_on_tainted_resource_without_mutations(self):
        def read(context, arguments):
            self.assertEqual(context, "test-context")
            self.assertEqual(arguments[0], "get")
            if arguments[1] == "crd":
                return {"status": {"conditions": [{"type": "Established", "status": "True"}]}}
            if arguments[1] == "clusterrole":
                return {"items": [{"metadata": {"name": name}} for name in ["admin", "edit"]]}
            return {
                "items": [
                    {
                        "metadata": {"name": "blocked"},
                        "status": {"conditions": [{"type": "Tainted", "status": "True"}]},
                    }
                ]
            }

        with mock.patch.object(prerequisites, "run_oc", side_effect=read):
            self.assertEqual(prerequisites.check("test-context", "security"), 1)


if __name__ == "__main__":
    unittest.main()
