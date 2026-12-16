"""Execute Argo CD's Lua checks against success, failure, and stale RHACS status."""

import unittest
from pathlib import Path

import yaml
from lupa import LuaRuntime

CHECKS = {
    item["kind"]: item["check"]
    for item in yaml.safe_load(
        (
            Path(__file__).resolve().parents[1] / "examples/prerequisites/argocd-health.yaml"
        ).read_text()
    )["resourceHealthChecks"]
}


def health(kind, conditions=None, **status):
    lua = LuaRuntime()
    obj = {"metadata": {"generation": 2}}
    if conditions is not None:
        obj["status"] = {"conditions": conditions, **status}
    lua.globals().obj = lua.table_from(obj, recursive=True)
    return lua.execute(CHECKS[kind])["status"]


def condition(kind, value=True):
    return {"type": kind, "status": "True" if value else "False"}


class HealthChecks(unittest.TestCase):
    def test_operand_requires_available_and_deployed(self):
        for kind in ["Central", "SecuredCluster"]:
            self.assertEqual(health(kind), "Progressing")
            self.assertEqual(health(kind, [condition("Deployed")]), "Progressing")
            ready = [condition("Deployed"), condition("Available")]
            self.assertEqual(health(kind, ready), "Healthy")
            self.assertEqual(health(kind, ready + [condition("Progressing")]), "Progressing")

    def test_terminal_failures_take_precedence_over_availability(self):
        for kind in ["Central", "SecuredCluster"]:
            for failure in ["Tainted", "Irreconcilable", "ReleaseFailed"]:
                ready = [condition("Deployed"), condition("Available"), condition(failure)]
                self.assertEqual(health(kind, ready), "Degraded")

    def test_stale_generation_does_not_report_healthy(self):
        ready = [condition("Deployed"), condition("Available")]
        self.assertEqual(health("SecuredCluster", ready, observedGeneration=1), "Progressing")
        self.assertEqual(health("SecuredCluster", ready, observedGeneration=2), "Healthy")

    def test_policy_requires_central_acceptance_and_id(self):
        self.assertEqual(health("SecurityPolicy"), "Progressing")
        self.assertEqual(health("SecurityPolicy", [condition("PolicyValidated")]), "Progressing")
        accepted = [condition("PolicyValidated"), condition("AcceptedByCentral")]
        self.assertEqual(health("SecurityPolicy", accepted), "Progressing")
        self.assertEqual(health("SecurityPolicy", accepted, policyId="policy-id"), "Healthy")
        self.assertEqual(
            health("SecurityPolicy", [condition("AcceptedByCentral", False)], policyId="old-id"),
            "Degraded",
        )
