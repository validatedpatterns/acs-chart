#!/usr/bin/env python3
"""Reconcile local RHACS registration and OIDC configuration without logging credentials."""

import base64
import copy
import datetime
import hashlib
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path


class BootstrapError(Exception):
    """A safe, actionable error suitable for a job log."""


class ApiError(BootstrapError):
    def __init__(self, method, path, status):
        self.status = status
        super().__init__(f"Central {method} {path.split('?')[0]} returned HTTP {status}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise BootstrapError("Central redirected a request. Configure its direct HTTPS endpoint")


class CentralClient:
    def __init__(self, endpoint, password, context, timeout):
        self.endpoint = endpoint.rstrip("/")
        self.authorization = "Basic " + base64.b64encode(("admin:" + password).encode()).decode()
        self.timeout = timeout
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context), NoRedirect()
        )

    def request(self, method, path, body=None):
        payload = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(
            self.endpoint + path,
            data=payload,
            method=method,
            headers={"Authorization": self.authorization, "Content-Type": "application/json"},
        )
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                data = response.read()
        except urllib.error.HTTPError as error:
            error.close()
            raise ApiError(method, path, error.code) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise BootstrapError(
                "Central connection failed. Check endpoint, TLS trust, and readiness"
            ) from None
        try:
            return json.loads(data) if data else {}
        except (ValueError, UnicodeError):
            raise BootstrapError("Central returned an invalid JSON response") from None


class KubernetesClient:
    def __init__(self, namespace, timeout):
        self.namespace = namespace
        self.timeout = timeout

    def command(self, arguments, payload=None):
        try:
            result = subprocess.run(
                [
                    "oc",
                    "--namespace",
                    self.namespace,
                    "--cache-dir=/tmp/oc-cache",
                    f"--request-timeout={self.timeout}s",
                ]
                + arguments,
                input=payload,
                text=True,
                capture_output=True,
                check=False,
                timeout=self.timeout + 10,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise BootstrapError("Kubernetes command failed or timed out") from None
        if result.returncode:
            # Server and CLI errors can include submitted Secret data.
            raise BootstrapError("Kubernetes operation failed. Check job RBAC and resource state")
        return result.stdout

    def get(self, kind, name):
        result = self.command(["get", kind, name, "--ignore-not-found", "-o", "json"])
        return json.loads(result) if result.strip() else None

    def create(self, document):
        self.command(["create", "-f", "-", "-o", "name"], json.dumps(document))

    def decode_manifest(self, content):
        result = self.command(
            ["create", "--dry-run=client", "--validate=false", "-f", "-", "-o", "json"], content
        )
        return json.loads(result)

    def save_state(self, name, state):
        existing = self.get("secret", name)
        document = {
            "apiVersion": "v1",
            "kind": "Secret",
            "type": "Opaque",
            "metadata": {"name": name, "namespace": self.namespace},
            "data": {
                "state": base64.b64encode(json.dumps(state, sort_keys=True).encode()).decode()
            },
        }
        if existing:
            document["metadata"]["resourceVersion"] = existing["metadata"]["resourceVersion"]
            self.command(["replace", "-f", "-", "-o", "name"], json.dumps(document))
        else:
            self.create(document)


def retry(operation, deadline, interval, description):
    last_error = None
    while time.monotonic() < deadline:
        try:
            return operation()
        except ApiError as error:
            if error.status in (400, 403):
                raise
            last_error = error
        except (BootstrapError, FileNotFoundError, ssl.SSLError) as error:
            last_error = error
        time.sleep(min(interval, max(0, deadline - time.monotonic())))
    # Missing mount errors contain paths only. API bodies and credentials are never included.
    reason = (
        str(last_error)
        if isinstance(last_error, BootstrapError)
        else "required data is unavailable"
    )
    raise BootstrapError(f"Timed out waiting for {description}. {reason}")


def secret_data(secret, key):
    try:
        value = base64.b64decode(secret["data"][key], validate=True)
    except (KeyError, TypeError, ValueError):
        raise BootstrapError(f"Required Secret key {key} is missing or invalid") from None
    if not value:
        raise BootstrapError(f"Required Secret key {key} is empty")
    return value


def enrolled(kubernetes):
    # CRS enrollment uses tls-cert-*; older init bundles use *-tls.
    # Require one complete layout, rather than mixing credentials from both.
    layouts = [
        {
            "tls-cert-" + service: ["cert.pem", "key.pem", "ca.pem"]
            for service in ["sensor", "collector", "admission-control"]
        },
        {
            service + "-tls": [service + "-cert.pem", service + "-key.pem", "ca.pem"]
            for service in ["sensor", "collector", "admission-control"]
        },
    ]
    for layout in layouts:
        for name, keys in layout.items():
            secret = kubernetes.get("secret", name)
            if not secret:
                break
            for key in keys:
                secret_data(secret, key)
        else:
            return True
    return False


def registration_matches(secret, config):
    secret_data(secret, "crs")
    annotations = secret.get("metadata", {}).get("annotations", {})
    for key, value in [
        ("acs.validatedpatterns.io/cluster-name", config["clusterName"]),
        ("acs.validatedpatterns.io/central-endpoint", config["sensorEndpoint"]),
    ]:
        if key in annotations and annotations[key] != value:
            raise BootstrapError(
                "Existing registration Secret belongs to a different cluster or Central"
            )
    expiry = annotations.get("crs.platform.stackrox.io/expires-at")
    if expiry:
        try:
            expired = datetime.datetime.fromisoformat(
                expiry.replace("Z", "+00:00")
            ) <= datetime.datetime.now(datetime.timezone.utc)
        except (ValueError, TypeError):
            raise BootstrapError("Registration Secret has an invalid expiry annotation") from None
        if expired:
            raise BootstrapError(
                "Registration Secret has expired. Supply fresh registration material"
            )


def register(central, kubernetes, config, deadline):
    current = kubernetes.get("securedcluster", config["securedClusterName"])
    if current:
        spec = current.get("spec", {})
        if (
            spec.get("clusterName") != config["clusterName"]
            or spec.get("centralEndpoint") != config["sensorEndpoint"]
        ):
            raise BootstrapError(
                "Existing SecuredCluster identity differs. Review migration before changing enrollment"
            )
    if enrolled(kubernetes):
        print("Existing enrollment TLS Secrets are present. Preserving enrollment")
        return
    existing = kubernetes.get("secret", "cluster-registration-secret")
    if existing:
        registration_matches(existing, config)
        print("Existing registration Secret is present")
        return
    # A unique, short-lived CRS allows recovery after a lost API response without revocation.
    registration_name = config["clusterName"][:40] + "-" + uuid.uuid4().hex[:12]
    response = central.request(
        "POST",
        "/v1/cluster-init/crs-extended",
        {
            "name": registration_name,
            "validFor": str(config["validitySeconds"]) + "s",
            "maxRegistrations": "1",
        },
    )
    try:
        content = base64.b64decode(response["crs"], validate=True).decode()
        returned = kubernetes.decode_manifest(content)
    except (KeyError, ValueError, UnicodeError):
        raise BootstrapError("Central returned invalid registration material") from None
    if (
        returned.get("kind") != "Secret"
        or returned.get("apiVersion") != "v1"
        or returned.get("metadata", {}).get("name") != "cluster-registration-secret"
    ):
        raise BootstrapError("Central registration response is not the expected Secret")
    secret_data(returned, "crs")
    annotations = {
        key: value
        for key, value in returned["metadata"].get("annotations", {}).items()
        if key.startswith("crs.platform.stackrox.io/")
    }
    annotations.update(
        {
            "acs.validatedpatterns.io/cluster-name": config["clusterName"],
            "acs.validatedpatterns.io/central-endpoint": config["sensorEndpoint"],
        }
    )
    document = {
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "Opaque",
        "metadata": {
            "name": "cluster-registration-secret",
            "namespace": kubernetes.namespace,
            "annotations": annotations,
        },
        "data": {"crs": returned["data"]["crs"]},
    }

    def persist():
        existing_secret = kubernetes.get("secret", "cluster-registration-secret")
        if existing_secret:
            registration_matches(existing_secret, config)
        else:
            kubernetes.create(document)

    retry(persist, deadline, config["retryIntervalSeconds"], "registration Secret persistence")
    print("Registration Secret is ready")


def load_state(kubernetes, name):
    secret = kubernetes.get("secret", name)
    if not secret:
        return {}
    try:
        return json.loads(secret_data(secret, "state"))
    except ValueError:
        raise BootstrapError("OIDC reconciliation state is invalid") from None


def mapping_key(mapping):
    return (mapping["key"], mapping["value"])


def reconcile_groups(central, provider_id, desired, previous):
    query = urllib.parse.urlencode({"authProviderId": provider_id})
    response = central.request("GET", "/v1/groups?" + query)
    current = {
        mapping_key(group["props"]): group
        for group in response.get("groups", [])
        if group.get("props", {}).get("authProviderId") == provider_id
    }
    wanted = {mapping_key(mapping): mapping for mapping in desired}
    if len(wanted) != len(desired):
        raise BootstrapError("OIDC roleMappings contain duplicate key/value pairs")
    for key, mapping in wanted.items():
        props = {"authProviderId": provider_id, "key": key[0], "value": key[1]}
        if key in current:
            if current[key].get("roleName") == mapping["roleName"]:
                continue
            props = copy.deepcopy(current[key]["props"])
            method = "PUT"
        else:
            method = "POST"
        central.request(method, "/v1/groups", {"roleName": mapping["roleName"], "props": props})
    for mapping in previous:
        key = mapping_key(mapping)
        if key not in wanted and key in current:
            props = current[key]["props"]
            central.request("DELETE", "/v1/groups?" + urllib.parse.urlencode(props))


def reconcile_oidc(central, kubernetes, config, client_secret):
    oidc = config["oidc"]
    state = load_state(kubernetes, config["stateSecretName"])
    # Changing the managed identity needs an explicit migration. Keep the previous provider intact.
    if state.get("providerName") and state["providerName"] != oidc["name"]:
        raise BootstrapError(
            "Managed OIDC provider name changed. Migrate its existing state explicitly"
        )
    hostname = oidc["uiEndpoint"]
    if not hostname:
        route = kubernetes.get("route", config["uiRouteName"])
        hostname = (route or {}).get("spec", {}).get("host")
        if not hostname:
            raise BootstrapError("Central UI Route is not ready")
    desired = {
        "name": oidc["name"],
        "type": "oidc",
        "enabled": oidc["providerEnabled"],
        "uiEndpoint": hostname,
        "config": {
            "issuer": oidc["issuer"],
            "client_id": oidc["clientId"],
            "client_secret": client_secret,
            "mode": "query",
        },
        "claimMappings": oidc["claimMappings"],
    }
    fingerprint = hashlib.sha256(json.dumps(desired, sort_keys=True).encode()).hexdigest()
    response = central.request("GET", "/v1/authProviders")
    providers = [p for p in response.get("authProviders", []) if p.get("name") == oidc["name"]]
    if len(providers) > 1 or (providers and providers[0].get("type") != "oidc"):
        raise BootstrapError(
            "Configured OIDC provider name is ambiguous or belongs to another provider type"
        )
    if providers:
        provider = providers[0]
        provider_id = provider["id"]
        observed = {
            key: provider.get(key)
            for key in ["name", "type", "enabled", "uiEndpoint", "claimMappings"]
        }
        expected = {key: desired[key] for key in observed}
        config_matches = all(
            provider.get("config", {}).get(key) == value
            for key, value in desired["config"].items()
            if key != "client_secret"
        )
        if (
            state.get("fingerprint") != fingerprint
            or state.get("providerId") != provider_id
            or observed != expected
            or not config_matches
        ):
            central.request(
                "PUT",
                "/v1/authProviders/" + urllib.parse.quote(provider_id, safe=""),
                {**desired, "id": provider_id},
            )
    else:
        provider = central.request("POST", "/v1/authProviders", desired)
        provider_id = provider.get("id")
        if not provider_id:
            raise BootstrapError("Central did not return an OIDC provider ID")
    previous = state.get("roleMappings", []) if state.get("providerId") == provider_id else []
    reconcile_groups(central, provider_id, oidc["roleMappings"], previous)
    updated = {
        "providerName": oidc["name"],
        "providerId": provider_id,
        "fingerprint": fingerprint,
        "roleMappings": oidc["roleMappings"],
    }
    if updated != state:
        kubernetes.save_state(config["stateSecretName"], updated)
    print("OIDC provider and role mappings are reconciled")


def main():
    config = json.loads(Path("/opt/acs/config.json").read_text())
    operation = sys.argv[1]
    deadline = time.monotonic() + config["timeoutSeconds"]
    interval = config["retryIntervalSeconds"]
    kubernetes = KubernetesClient(os.environ["POD_NAMESPACE"], config["requestTimeoutSeconds"])

    def connect():
        password = Path("/credentials/admin/password").read_text()
        if not password:
            raise BootstrapError("Admin password is empty")
        if config["insecureSkipVerify"]:
            context = ssl._create_unverified_context()  # Explicit chart opt-in only.
        else:
            context = ssl.create_default_context()
            context.load_verify_locations(cafile="/trust/ca.pem")
        client = CentralClient(
            config["centralEndpoint"], password, context, config["requestTimeoutSeconds"]
        )
        client.request("GET", "/v1/authProviders")
        return client

    central = retry(connect, deadline, interval, "authenticated Central API")
    if operation == "register":
        register(central, kubernetes, config, deadline)
    elif operation == "oidc":

        def reconcile():
            secret = Path("/credentials/oidc/client-secret").read_text()
            if not secret:
                raise BootstrapError("OIDC client secret is empty")
            reconcile_oidc(central, kubernetes, config, secret)

        retry(reconcile, deadline, interval, "OIDC reconciliation")
    else:
        raise BootstrapError("Unsupported bootstrap operation")


if __name__ == "__main__":
    try:
        main()
    except BootstrapError as error:
        print(f"ERROR {error}", file=sys.stderr)
        sys.exit(1)
