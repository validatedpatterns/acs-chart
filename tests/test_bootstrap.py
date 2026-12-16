"""Verify API reconciliation, registration recovery, and safe error reporting."""

import base64
import copy
import importlib.util
import json
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "acs_bootstrap", ROOT / "files/scripts/acs_bootstrap.py"
)
bootstrap = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bootstrap)


def encoded(value):
    return base64.b64encode(value.encode()).decode()


class FakeKubernetes:
    namespace = "security-test"

    def __init__(self):
        self.objects = {}
        self.created = []
        self.state_writes = 0
        self.fail_create_once = False

    def get(self, kind, name):
        return copy.deepcopy(self.objects.get((kind, name)))

    def create(self, document):
        if self.fail_create_once:
            self.fail_create_once = False
            raise bootstrap.BootstrapError("temporary Kubernetes failure")
        self.objects[("secret", document["metadata"]["name"])] = copy.deepcopy(document)
        self.created.append(copy.deepcopy(document))

    def decode_manifest(self, content):
        return json.loads(content)

    def save_state(self, name, state):
        self.state_writes += 1
        self.objects[("secret", name)] = {"data": {"state": encoded(json.dumps(state))}}


class FakeCentral:
    def __init__(self):
        self.providers = []
        self.groups = []
        self.writes = []
        self.fail_group_once = False

    def request(self, method, path, body=None):
        if method != "GET":
            self.writes.append((method, path, copy.deepcopy(body)))
        if path == "/v1/cluster-init/crs-extended":
            doc = {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": "cluster-registration-secret",
                    "annotations": {"crs.platform.stackrox.io/name": body["name"]},
                },
                "data": {"crs": encoded("registration-data")},
            }
            return {"crs": encoded(json.dumps(doc))}
        if path == "/v1/authProviders" and method == "GET":
            return {"authProviders": copy.deepcopy(self.providers)}
        if path.startswith("/v1/authProviders") and method in ["POST", "PUT"]:
            provider = copy.deepcopy(body)
            provider["id"] = body.get("id", "provider-id")
            self.providers = [provider]
            return copy.deepcopy(provider)
        if path.startswith("/v1/groups"):
            if self.fail_group_once and method == "POST":
                self.fail_group_once = False
                raise bootstrap.ApiError(method, path, 503)
            if method == "GET":
                return {"groups": copy.deepcopy(self.groups)}
            if method in ["POST", "PUT"]:
                key = bootstrap.mapping_key(body["props"])
                self.groups = [
                    group for group in self.groups if bootstrap.mapping_key(group["props"]) != key
                ]
                self.groups.append(copy.deepcopy(body))
            if method == "DELETE":
                query = bootstrap.urllib.parse.parse_qs(bootstrap.urllib.parse.urlparse(path).query)
                self.groups = [
                    group
                    for group in self.groups
                    if (group["props"]["key"], group["props"]["value"])
                    != (query["key"][0], query["value"][0])
                ]
            return {}
        raise AssertionError((method, path))


class BootstrapContract(unittest.TestCase):
    def setUp(self):
        self.central = FakeCentral()
        self.kubernetes = FakeKubernetes()
        self.config = {
            "clusterName": "hub",
            "securedClusterName": "acs-secured-cluster",
            "sensorEndpoint": "central.example:443",
            "validitySeconds": 3600,
            "retryIntervalSeconds": 0,
            "stateSecretName": "acs-oidc-state",
            "uiRouteName": "central-reencrypt",
            "oidc": {
                "name": "OIDC",
                "providerEnabled": True,
                "uiEndpoint": "ui.example",
                "issuer": "https://idp.example/realm",
                "clientId": "acs",
                "claimMappings": {"roles": "roles"},
                "roleMappings": [{"key": "roles", "value": "acs-admin", "roleName": "Admin"}],
            },
        }

    def register(self):
        bootstrap.register(self.central, self.kubernetes, self.config, time.monotonic() + 2)

    def oidc(self, secret="test-client-credential"):
        bootstrap.reconcile_oidc(self.central, self.kubernetes, self.config, secret)

    def test_registration_is_single_use_short_lived_and_idempotent(self):
        self.register()
        self.register()
        self.assertEqual(len(self.central.writes), 1)
        method, path, body = self.central.writes[0]
        self.assertEqual((method, path), ("POST", "/v1/cluster-init/crs-extended"))
        self.assertEqual(body["maxRegistrations"], "1")
        self.assertEqual(body["validFor"], "3600s")
        self.assertEqual(len(self.kubernetes.created), 1)
        self.assertEqual(self.kubernetes.created[0]["metadata"]["namespace"], "security-test")

    def test_kubernetes_retry_does_not_generate_second_crs(self):
        self.kubernetes.fail_create_once = True
        self.register()
        self.assertEqual(len(self.central.writes), 1)

    def test_existing_enrollment_is_preserved(self):
        for service in ["sensor", "collector", "admission-control"]:
            self.kubernetes.objects[("secret", service + "-tls")] = {
                "data": {
                    key: encoded("existing")
                    for key in [service + "-cert.pem", service + "-key.pem", "ca.pem"]
                }
            }
        self.register()
        self.assertEqual(self.central.writes, [])

    def test_crs_enrollment_is_preserved_even_after_registration_expiry(self):
        for service in ["sensor", "collector", "admission-control"]:
            self.kubernetes.objects[("secret", "tls-cert-" + service)] = {
                "data": {key: encoded("existing") for key in ["cert.pem", "key.pem", "ca.pem"]}
            }
        self.kubernetes.objects[("secret", "cluster-registration-secret")] = {
            "metadata": {
                "annotations": {"crs.platform.stackrox.io/expires-at": "2000-01-01T00:00:00Z"}
            },
            "data": {"crs": encoded("expired")},
        }
        self.register()
        self.assertEqual(self.central.writes, [])
        self.assertEqual(self.kubernetes.created, [])

    def test_partial_crs_enrollment_is_not_treated_as_complete(self):
        self.kubernetes.objects[("secret", "tls-cert-sensor")] = {
            "data": {key: encoded("existing") for key in ["cert.pem", "key.pem", "ca.pem"]}
        }
        self.assertFalse(bootstrap.enrolled(self.kubernetes))

    def test_mismatched_existing_cluster_is_rejected_without_revocation(self):
        self.kubernetes.objects[("securedcluster", "acs-secured-cluster")] = {
            "spec": {"clusterName": "another", "centralEndpoint": "central.example:443"}
        }
        with self.assertRaisesRegex(bootstrap.BootstrapError, "identity differs"):
            self.register()
        self.assertEqual(self.central.writes, [])

    def test_expired_crs_is_reported_without_revocation(self):
        self.kubernetes.objects[("secret", "cluster-registration-secret")] = {
            "metadata": {
                "annotations": {"crs.platform.stackrox.io/expires-at": "2000-01-01T00:00:00Z"}
            },
            "data": {"crs": encoded("expired")},
        }
        with self.assertRaisesRegex(bootstrap.BootstrapError, "expired"):
            self.register()
        self.assertEqual(self.central.writes, [])

    def test_registration_endpoint_change_is_rejected(self):
        self.register()
        self.config["sensorEndpoint"] = "other.example:443"
        with self.assertRaisesRegex(bootstrap.BootstrapError, "different cluster or Central"):
            self.register()

    def test_bad_registration_response_cannot_create_another_resource(self):
        bad = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "unrelated"},
            "data": {"crs": encoded("token")},
        }
        self.central.request = mock.Mock(return_value={"crs": encoded(json.dumps(bad))})
        with self.assertRaisesRegex(bootstrap.BootstrapError, "expected Secret"):
            self.register()
        self.assertEqual(self.kubernetes.created, [])

    def test_oidc_repeated_sync_is_a_noop(self):
        self.oidc()
        writes = copy.deepcopy(self.central.writes)
        self.oidc()
        self.assertEqual(self.central.writes, writes)
        self.assertEqual(self.kubernetes.state_writes, 1)
        state = bootstrap.load_state(self.kubernetes, "acs-oidc-state")
        self.assertNotIn("test-client-credential", json.dumps(state))

    def test_oidc_rotation_updates_exact_provider(self):
        self.oidc()
        self.oidc("replacement-client-credential")
        self.assertEqual(len(self.central.providers), 1)
        self.assertEqual(
            self.central.providers[0]["config"]["client_secret"], "replacement-client-credential"
        )
        self.assertEqual(self.central.writes[-1][0], "PUT")

    def test_oidc_partial_failure_recovers_without_duplicate_provider(self):
        self.central.fail_group_once = True
        with self.assertRaises(bootstrap.ApiError):
            self.oidc()
        self.oidc()
        self.assertEqual(
            len(
                [
                    write
                    for write in self.central.writes
                    if write[:2] == ("POST", "/v1/authProviders")
                ]
            ),
            1,
        )
        self.assertEqual(len(self.central.groups), 1)

    def test_only_previously_managed_role_mappings_are_removed(self):
        self.oidc()
        self.central.groups.append(
            {
                "roleName": "Analyst",
                "props": {"authProviderId": "provider-id", "key": "groups", "value": "unmanaged"},
            }
        )
        self.config["oidc"]["roleMappings"] = []
        self.oidc()
        self.assertEqual(len(self.central.groups), 1)
        self.assertEqual(self.central.groups[0]["props"]["value"], "unmanaged")

    def test_existing_role_mapping_is_updated(self):
        self.oidc()
        self.config["oidc"]["roleMappings"][0]["roleName"] = "Analyst"
        self.oidc()
        self.assertEqual(self.central.groups[0]["roleName"], "Analyst")

    def test_provider_drift_is_corrected(self):
        self.oidc()
        self.central.providers[0]["uiEndpoint"] = "wrong.example"
        self.oidc()
        self.assertEqual(self.central.providers[0]["uiEndpoint"], "ui.example")

    def test_unrelated_provider_type_is_preserved(self):
        self.central.providers = [{"id": "other", "name": "OIDC", "type": "saml"}]
        with self.assertRaisesRegex(bootstrap.BootstrapError, "another provider type"):
            self.oidc()
        self.assertEqual(self.central.writes, [])

    def test_configured_route_is_discovered_in_target_namespace(self):
        self.config["oidc"]["uiEndpoint"] = ""
        self.kubernetes.objects[("route", "central-reencrypt")] = {
            "spec": {"host": "actual.example"}
        }
        self.oidc()
        self.assertEqual(self.central.providers[0]["uiEndpoint"], "actual.example")

    def test_credentials_are_absent_from_http_errors(self):
        client = bootstrap.CentralClient(
            "https://central", "test-admin-secret", bootstrap.ssl.create_default_context(), 1
        )
        error = bootstrap.urllib.error.HTTPError(
            "https://central", 401, "secret response", {}, None
        )
        client.opener.open = mock.Mock(side_effect=error)
        with self.assertRaisesRegex(bootstrap.ApiError, "HTTP 401") as raised:
            client.request("POST", "/v1/authProviders", {"client_secret": "client-value"})
        self.assertNotIn("secret response", str(raised.exception))
        self.assertNotIn("test-admin-secret", str(raised.exception))

    def test_authenticated_requests_do_not_follow_redirects(self):
        with self.assertRaisesRegex(bootstrap.BootstrapError, "redirected"):
            bootstrap.NoRedirect().redirect_request(
                None, None, 302, "", {}, "https://other.example"
            )

    def test_retry_is_bounded_and_recovers(self):
        operation = mock.Mock(side_effect=[bootstrap.ApiError("GET", "/ready", 503), "ready"])
        self.assertEqual(bootstrap.retry(operation, time.monotonic() + 1, 0, "readiness"), "ready")
        with self.assertRaisesRegex(bootstrap.BootstrapError, "Timed out"):
            bootstrap.retry(operation, time.monotonic() - 1, 0, "readiness")

    def test_cli_errors_do_not_print_secret_payload(self):
        client = bootstrap.KubernetesClient("security", 1)
        result = mock.Mock(returncode=1, stderr="secret-value", stdout="")
        with mock.patch.object(bootstrap.subprocess, "run", return_value=result):
            with self.assertRaises(bootstrap.BootstrapError) as raised:
                client.create({"data": {"password": "secret-value"}})
        self.assertNotIn("secret-value", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
