#!/usr/bin/env python3
"""Read-only RHACS API and RBAC checks to run before creating ACS resources."""

import argparse
import json
import subprocess
import sys

RESOURCES = ("centrals", "securedclusters")
WRITE_VERBS = {"*", "create", "update", "patch", "delete", "deletecollection"}


def unsafe_rules(role):
    """Find inherited writes, including wildcard grants and named-resource updates."""
    return [
        rule
        for rule in role.get("rules") or []
        if set(rule.get("apiGroups", [])) & {"*", "platform.stackrox.io"}
        and set(rule.get("resources", [])) & {"*", *RESOURCES}
        and set(rule.get("verbs", [])) & WRITE_VERBS
    ]


def run_oc(context, arguments):
    result = subprocess.run(
        ["oc", "--context", context, "--request-timeout=20s"] + arguments,
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode:
        raise RuntimeError("oc failed: " + " ".join(arguments[:4]))
    return json.loads(result.stdout)


def check(context, namespace, policies=False):
    failures = []

    def report(ok, message):
        print(("PASS " if ok else "FAIL ") + message)
        if not ok:
            failures.append(message)

    crds = [name + ".platform.stackrox.io" for name in RESOURCES]
    if policies:
        crds.append("securitypolicies.config.stackrox.io")
    for name in crds:
        crd = run_oc(context, ["get", "crd", name, "-o", "json"])
        report(
            any(
                c.get("type") == "Established" and c.get("status") == "True"
                for c in crd.get("status", {}).get("conditions", [])
            ),
            name + " is established",
        )

    roles = run_oc(context, ["get", "clusterrole", "admin", "edit", "-o", "json"])
    for role in roles["items"]:
        report(
            not unsafe_rules(role),
            role["metadata"]["name"] + " does not grant Central/SecuredCluster writes",
        )

    for name in RESOURCES:
        objects = run_oc(
            context, ["get", name + ".platform.stackrox.io", "-n", namespace, "-o", "json"]
        )
        for obj in objects["items"]:
            report(
                not any(
                    c.get("type") == "Tainted" and c.get("status") == "True"
                    for c in obj.get("status", {}).get("conditions", [])
                ),
                name + "/" + obj["metadata"]["name"] + " is not marked Tainted",
            )
    if failures:
        print(
            "Resolve failed prerequisites before syncing ACS. See docs/prerequisites.md. "
            "This command changes no resources."
        )
    else:
        print(
            "Prerequisite checks passed. Separately verify the trusted GitOps controller's "
            "permissions, credentials, storage, and capacity."
        )
    return 1 if failures else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--policies", action="store_true")
    args = parser.parse_args()
    return check(args.context, args.namespace, args.policies)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RuntimeError as error:
        print(f"ERROR {error}", file=sys.stderr)
        sys.exit(1)
