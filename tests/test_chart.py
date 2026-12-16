"""Exercise the public chart contract against RHACS 4.11.5 schemas and the ZTVP baseline."""

import copy
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import jsonschema
import yaml

ROOT = Path(__file__).resolve().parents[1]


def render(values=None, namespace="security-test", release="acs", succeeds=True):
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml") as handle:
        yaml.safe_dump(values or {}, handle)
        handle.flush()
        result = subprocess.run(
            ["helm", "template", release, str(ROOT), "--namespace", namespace, "-f", handle.name],
            capture_output=True,
            text=True,
            check=False,
        )
    if succeeds and result.returncode:
        raise AssertionError(result.stderr)
    if not succeeds:
        if not result.returncode:
            raise AssertionError("Expected values validation to reject this configuration")
        return result.stderr
    return [doc for doc in yaml.safe_load_all(result.stdout) if doc]


def object_of(objects, kind):
    return next(obj for obj in objects if obj["kind"] == kind)


def strict_schema(schema):
    schema = copy.deepcopy(schema)
    if isinstance(schema, dict):
        for key, value in list(schema.items()):
            schema[key] = strict_schema(value)
        if "properties" in schema and not schema.get("x-kubernetes-preserve-unknown-fields"):
            schema.setdefault("additionalProperties", False)
    elif isinstance(schema, list):
        schema = [strict_schema(value) for value in schema]
    return schema


class ChartContract(unittest.TestCase):
    def test_default_is_central_only_without_integrations_or_credentials(self):
        objects = render()
        self.assertEqual([obj["kind"] for obj in objects], ["Central"])
        self.assertEqual(
            object_of(objects, "Central")["spec"]["central"]["adminPasswordSecret"]["name"],
            "central-admin-password",
        )

    def test_disabled_chart_has_no_remaining_resources(self):
        self.assertEqual(render({"central": {"enabled": False}}), [])

    def test_examples_validate_against_operator_schemas(self):
        schemas = {
            p.stem: json.loads(p.read_text()) for p in (ROOT / "tests/schemas").glob("*.json")
        }
        for path in (ROOT / "examples").glob("*.yaml"):
            with self.subTest(profile=path.name):
                for obj in render(yaml.safe_load(path.read_text())):
                    if obj["kind"] in schemas:
                        schema = strict_schema(schemas[obj["kind"]]["properties"]["spec"])
                        jsonschema.Draft7Validator(schema).validate(obj["spec"])

    def test_custom_endpoint_and_namespace_are_honored(self):
        values = yaml.safe_load((ROOT / "examples/secured-cluster-only.yaml").read_text())
        values["securedCluster"]["centralEndpoint"] = "remote.example:8443"
        objects = render(values, namespace="another-security", release="edge")
        self.assertEqual(len(objects), 1)
        obj = objects[0]
        self.assertEqual(obj["kind"], "SecuredCluster")
        self.assertEqual(obj["metadata"]["namespace"], "another-security")
        self.assertEqual(obj["spec"]["centralEndpoint"], "remote.example:8443")
        self.assertNotIn("stackrox", obj["metadata"]["name"])

    def test_sensor_route_and_browser_route_are_independent(self):
        values = {
            "securedCluster": {"enabled": True, "clusterName": "hub"},
            "central": {
                "exposure": {
                    "route": {"host": "sensor.example", "reencrypt": {"host": "ui.example"}}
                }
            },
            "consoleLink": {"enabled": True},
        }
        objects = render(values)
        self.assertEqual(
            object_of(objects, "SecuredCluster")["spec"]["centralEndpoint"], "sensor.example:443"
        )
        self.assertEqual(object_of(objects, "ConsoleLink")["spec"]["href"], "https://ui.example")

    def test_derived_routes_use_release_namespace(self):
        objects = render(
            {
                "global": {"localClusterDomain": "apps.example.com", "localClusterName": "hub"},
                "securedCluster": {"enabled": True},
                "consoleLink": {"enabled": True},
            },
            namespace="security",
        )
        self.assertEqual(
            object_of(objects, "SecuredCluster")["spec"]["centralEndpoint"],
            "central-security.apps.example.com:443",
        )
        self.assertEqual(
            object_of(objects, "ConsoleLink")["spec"]["href"],
            "https://central-reencrypt-security.apps.example.com",
        )

    def test_explicit_console_url_does_not_require_domain(self):
        obj = object_of(
            render({"consoleLink": {"enabled": True, "url": "https://console.example"}}),
            "ConsoleLink",
        )
        self.assertEqual(obj["spec"]["href"], "https://console.example")

    def test_bootstrap_endpoint_uses_certificate_san_and_honors_override(self):
        values = yaml.safe_load((ROOT / "examples/hub.yaml").read_text())
        for namespace in ["stackrox", "security-test"]:
            with self.subTest(namespace=namespace):
                configmap = object_of(render(values, namespace=namespace), "ConfigMap")
                config = json.loads(configmap["data"]["config.json"])
                self.assertEqual(config["centralEndpoint"], f"https://central.{namespace}.svc:443")
                self.assertFalse(config["insecureSkipVerify"])
        values["jobs"] = {"centralEndpoint": "https://external.example:8443"}
        config = json.loads(object_of(render(values), "ConfigMap")["data"]["config.json"])
        self.assertEqual(config["centralEndpoint"], "https://external.example:8443")

    def test_missing_cluster_identity_and_endpoint_fail(self):
        self.assertIn("clusterName", render({"securedCluster": {"enabled": True}}, succeeds=False))
        self.assertIn(
            "centralEndpoint",
            render(
                {
                    "central": {"enabled": False},
                    "securedCluster": {"enabled": True, "clusterName": "edge"},
                },
                succeeds=False,
            ),
        )

    def test_no_local_bootstrap_for_remote_secured_cluster(self):
        self.assertIn(
            "registration.mode=existing",
            render(
                {
                    "central": {"enabled": False},
                    "securedCluster": {
                        "enabled": True,
                        "clusterName": "edge",
                        "centralEndpoint": "central.example:443",
                        "registration": {"mode": "create"},
                    },
                },
                succeeds=False,
            ),
        )

    def test_policy_scope_and_disabled_state_are_preserved(self):
        values = {
            "central": {"enabled": False},
            "policies": {
                "enabled": True,
                "defaults": {"scope": [{"namespace": "payments"}]},
                "items": {
                    "stop-suspicious-exec": {"spec": {"disabled": True}},
                    "prevent-runtime-privilege-escalation": {"enabled": False},
                },
            },
        }
        objects = render(values)
        self.assertEqual(len(objects), 3)
        for obj in objects:
            self.assertEqual(obj["metadata"]["namespace"], "security-test")
            self.assertEqual(
                obj["spec"]["scope"],
                [{"namespace": "payments", "label": {}, "clusterLabel": {}, "namespaceLabel": {}}],
            )
            self.assertEqual(obj["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"], "51")
        policy = next(obj for obj in objects if obj["metadata"]["name"] == "stop-suspicious-exec")
        self.assertTrue(policy["spec"]["disabled"])

    def test_enabled_policies_omit_false_disabled_and_preserve_selectors(self):
        scope = {
            "namespace": "payments",
            "label": {"key": "app", "value": "checkout"},
            "clusterLabel": {"key": "environment", "value": "test"},
            "namespaceLabel": {"key": "tenant", "value": "team-a"},
        }
        objects = render(
            {
                "central": {"enabled": False},
                "policies": {"enabled": True, "defaults": {"scope": [scope]}},
            }
        )
        for obj in objects:
            self.assertNotIn("disabled", obj["spec"])
            self.assertEqual(obj["spec"]["scope"], [scope])

    def test_cluster_and_namespace_label_scopes_are_restricted(self):
        for selector in ["clusterLabel", "namespaceLabel"]:
            scope = {selector: {"key": "tenant", "value": "team-a"}}
            objects = render(
                {
                    "central": {"enabled": False},
                    "policies": {"enabled": True, "defaults": {"scope": [scope]}},
                }
            )
            for obj in objects:
                self.assertEqual(obj["spec"]["scope"][0][selector], scope[selector])

    def test_custom_policy_is_supported(self):
        values = {
            "policies": {
                "enabled": True,
                "defaults": {"scope": [{"namespace": "payments"}]},
                "items": {
                    "custom-policy": {
                        "spec": {
                            "policyName": "Custom",
                            "severity": "LOW_SEVERITY",
                            "lifecycleStages": ["DEPLOY"],
                            "categories": ["Security Best Practices"],
                            "policySections": [
                                {
                                    "sectionName": "Network policy",
                                    "policyGroups": [
                                        {
                                            "fieldName": "Has Ingress Network Policy",
                                            "values": [{"value": "false"}],
                                        }
                                    ],
                                }
                            ],
                        }
                    }
                },
            }
        }
        self.assertTrue(any(obj["metadata"]["name"] == "custom-policy" for obj in render(values)))

    def test_empty_and_unrestricted_policy_scope_need_explicit_opt_in(self):
        for scope in [[], [{}], [{"namespace": "", "label": {}}]]:
            with self.subTest(scope=scope):
                self.assertIn(
                    "scope",
                    render(
                        {"policies": {"enabled": True, "defaults": {"scope": scope}}},
                        succeeds=False,
                    ),
                )
        objects = render({"policies": {"enabled": True, "defaults": {"allowClusterWide": True}}})
        self.assertEqual(len([obj for obj in objects if obj["kind"] == "SecurityPolicy"]), 4)

    def test_policies_require_config_controller(self):
        self.assertIn(
            "Config as Code",
            render(
                {
                    "central": {"configAsCode": {"configAsCodeComponent": "Disabled"}},
                    "policies": {
                        "enabled": True,
                        "defaults": {"scope": [{"namespace": "payments"}]},
                    },
                },
                succeeds=False,
            ),
        )

    def test_external_secret_inputs_are_mapped(self):
        values = {
            "global": {"secretStore": {"name": "team-store", "kind": "SecretStore"}},
            "central": {
                "adminPassword": {
                    "secretName": "custom-admin",
                    "externalSecret": {
                        "enabled": True,
                        "remoteRef": {"key": "team/acs", "property": "admin"},
                    },
                }
            },
        }
        obj = object_of(render(values), "ExternalSecret")
        self.assertEqual(obj["spec"]["target"]["name"], "custom-admin")
        self.assertEqual(
            obj["spec"]["secretStoreRef"], {"name": "team-store", "kind": "SecretStore"}
        )
        self.assertEqual(
            obj["spec"]["data"],
            [{"secretKey": "password", "remoteRef": {"key": "team/acs", "property": "admin"}}],
        )

    def test_known_unused_and_misspelled_values_fail_schema_validation(self):
        for values in [
            {"central": {"persistence": {"size": "100Gi"}}},
            {"securedCluster": {"centralEndpont": "wrong.example:443"}},
            {"oidc": {"enabled": True}},
        ]:
            with self.subTest(values=values):
                render(values, succeeds=False)

    def test_framework_values_are_accepted(self):
        render(
            {
                "clusterGroup": {"name": "hub"},
                "extraParametersNested": {"arbitrary": "value"},
                "global": {"repoURL": "https://example.com/pattern.git", "targetRevision": "main"},
            }
        )

    def test_bootstrap_waves_permissions_and_bounded_jobs(self):
        values = yaml.safe_load((ROOT / "examples/ztvp.yaml").read_text())
        objects = render(values)
        jobs = [obj for obj in objects if obj["kind"] == "Job"]
        self.assertEqual(
            {obj["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"] for obj in jobs},
            {"43", "44"},
        )
        for job in jobs:
            self.assertGreater(job["spec"]["activeDeadlineSeconds"], 900)
            self.assertEqual(
                job["metadata"]["annotations"]["argocd.argoproj.io/hook-delete-policy"],
                "BeforeHookCreation",
            )
            container = job["spec"]["template"]["spec"]["containers"][0]
            self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
            self.assertNotIn("latest", container["image"])
        self.assertFalse(
            any(obj["kind"] in ["ClusterRole", "ClusterRoleBinding"] for obj in objects)
        )
        role = object_of(objects, "Role")
        self.assertFalse(
            any(
                "delete" in rule["verbs"] or "deployments" in rule["resources"]
                for rule in role["rules"]
            )
        )

    def test_repeated_render_is_identical(self):
        values = yaml.safe_load((ROOT / "examples/ztvp.yaml").read_text())
        self.assertEqual(render(values), render(values))

    def test_database_storage_values_target_current_operator_fields(self):
        pvc = {
            "persistentVolumeClaim": {
                "claimName": "existing-db",
                "size": "200Gi",
                "storageClassName": "fast",
            }
        }
        obj = object_of(
            render(
                {"central": {"db": {"persistence": pvc}, "scannerV4": {"db": {"persistence": pvc}}}}
            ),
            "Central",
        )
        self.assertEqual(obj["spec"]["central"]["db"]["persistence"], pvc)
        self.assertEqual(obj["spec"]["scannerV4"]["db"]["persistence"], pvc)
        self.assertNotIn("persistence", obj["spec"]["central"])

    def test_ztvp_effective_specs_match_baseline(self):
        baseline = json.loads((ROOT / "tests/ztvp-baseline.json").read_text())
        objects = render(
            yaml.safe_load((ROOT / "examples/ztvp.yaml").read_text()), namespace="stackrox"
        )
        for obj in objects:
            key = obj["kind"] + "/" + obj["metadata"]["name"]
            if key not in baseline:
                continue
            spec = copy.deepcopy(obj["spec"])
            expected = copy.deepcopy(baseline[key])
            if obj["kind"] == "Central":
                self.assertEqual(spec.pop("configAsCode"), {"configAsCodeComponent": "Enabled"})
            elif obj["kind"] == "SecurityPolicy":
                self.assertFalse(spec.pop("disabled", False))
                for policy in [spec, expected]:
                    for scope in policy.get("scope", []):
                        for selector in ["label", "clusterLabel", "namespaceLabel"]:
                            if not scope.get(selector):
                                scope.pop(selector, None)
            self.assertEqual(spec, expected, key)
        self.assertEqual(len(baseline), 6)


if __name__ == "__main__":
    unittest.main()
