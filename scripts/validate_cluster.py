#!/usr/bin/env python3
"""Read-only readiness checks for an ACS Application. Never retrieve Secret payloads."""

import argparse
import json
import subprocess
import sys


def read_resource(arguments, context, namespace=None):
    command = ["oc", "--request-timeout=20s"]
    if context:
        command += ["--context", context]
    if namespace:
        command += ["--namespace", namespace]
    result = subprocess.run(
        command + ["get"] + arguments + ["-o", "json"], capture_output=True, text=True, check=False
    )
    if result.returncode:
        raise RuntimeError(
            "Could not read "
            + " ".join(arguments)
            + ". Check context, access, and resource existence"
        )
    return json.loads(result.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", default="")
    parser.add_argument("--namespace", default="stackrox")
    parser.add_argument("--application", default="acs")
    parser.add_argument("--argocd-namespace", default="vp-gitops")
    parser.add_argument("--central-name", default="stackrox-central-services")
    parser.add_argument("--secured-cluster-name", default="stackrox-secured-cluster-services")
    parser.add_argument(
        "--policy-namespace",
        action="append",
        help="Expected policy scope; repeat for each namespace",
    )
    args = parser.parse_args()
    expected_scope = set(args.policy_namespace or ["qtodo", "qtodo-db"])
    failures = []

    def check(ok, message):
        print(("PASS " if ok else "FAIL ") + message)
        if not ok:
            failures.append(message)

    read_resource(["clusterversion", "version"], args.context)
    app = read_resource(
        ["applications.argoproj.io", args.application], args.context, args.argocd_namespace
    )
    check(app.get("status", {}).get("sync", {}).get("status") == "Synced", "Argo CD reports Synced")
    check(
        app.get("status", {}).get("health", {}).get("status") == "Healthy",
        "Argo CD reports Healthy",
    )
    for resource, name in [
        ("centrals.platform.stackrox.io", args.central_name),
        ("securedclusters.platform.stackrox.io", args.secured_cluster_name),
    ]:
        obj = read_resource([resource, name], args.context, args.namespace)
        conditions = obj.get("status", {}).get("conditions", [])
        check(
            any(c.get("type") == "Deployed" and c.get("status") == "True" for c in conditions),
            resource + " reports Deployed",
        )
        check(
            any(c.get("type") == "Available" and c.get("status") == "True" for c in conditions)
            and not any(
                c.get("type") in {"Tainted", "Irreconcilable"} and c.get("status") == "True"
                for c in conditions
            ),
            resource + " is available without terminal reconciliation errors",
        )
    for name in [
        "central",
        "central-db",
        "config-controller",
        "scanner-v4-db",
        "scanner-v4-indexer",
        "scanner-v4-matcher",
        "sensor",
        "admission-control",
    ]:
        obj = read_resource(["deployment", name], args.context, args.namespace)
        desired = obj.get("spec", {}).get("replicas", 1)
        status = obj.get("status", {})
        check(
            desired > 0
            and status.get("availableReplicas", 0) >= desired
            and status.get("observedGeneration", 0) >= obj["metadata"]["generation"],
            name + " deployment is available",
        )
    collector = read_resource(["daemonset", "collector"], args.context, args.namespace)
    status = collector.get("status", {})
    check(
        status.get("desiredNumberScheduled", 0) > 0
        and status.get("numberReady", 0) == status.get("desiredNumberScheduled"),
        "collector is ready on all scheduled nodes",
    )
    policies = read_resource(["securitypolicies.config.stackrox.io"], args.context, args.namespace)
    expected = {
        "stop-suspicious-exec",
        "prevent-runtime-privilege-escalation",
        "deployments-should-have-at-least-one-egress-network-policy-as-code",
        "deployments-should-have-at-least-one-ingress-network-policy-as-code",
    }
    selected = [obj for obj in policies.get("items", []) if obj["metadata"]["name"] in expected]
    check(len(selected) == len(expected), "all four ZTVP SecurityPolicies exist")
    for obj in selected:
        status = obj.get("status", {})
        accepted = status.get("accepted") is True or any(
            c.get("type") in {"AcceptedByCentral", "Accepted"} and c.get("status") == "True"
            for c in status.get("conditions", [])
        )
        check(
            accepted and bool(status.get("policyId")),
            obj["metadata"]["name"] + " is accepted by Central",
        )
        check(
            {item.get("namespace") for item in obj["spec"].get("scope", [])} == expected_scope,
            obj["metadata"]["name"] + " has the expected namespace scope",
        )
    print(
        "This check covers Kubernetes readiness. Verify ACS enrollment health, image scanning, OIDC login, and policy enforcement separately"
    )
    return 1 if failures else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RuntimeError as error:
        print(f"ERROR {error}", file=sys.stderr)
        sys.exit(1)
