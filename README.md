**ACS for Validated Patterns**

This Helm chart configures operator-managed Red Hat Advanced Cluster Security. One package contains Central, SecuredCluster, optional OIDC reconciliation, and four configurable security policies. The RHACS Operator and its CRDs must be installed by the consuming pattern.

The initial version is `0.1.0`. Its schema fixtures target RHACS 4.11.5. Live validation results are recorded separately. `appVersion` documents the API baseline. The consuming pattern's Subscription selects the installed operator version.

The supported lifecycle uses Validated Patterns and Argo CD. The jobs use Argo CD Sync hooks with bounded retries. A plain Helm installation does not execute Argo CD waves and has separate upgrade semantics for Jobs.

Run the [cluster prerequisite check](docs/prerequisites.md) before the first sync. RHACS 4.11.9 rejects unsafe default-role aggregation on affected OLM installations. The chart does not change cluster-wide OLM settings or recreate tainted Central resources.

| Example | Components and prerequisites |
| --- | --- |
| `examples/central-only.yaml` | Central and an existing administrator Secret |
| `examples/hub.yaml` | Central, local CRS registration, and SecuredCluster |
| `examples/secured-cluster-only.yaml` | SecuredCluster with an explicit Central endpoint and pre-provisioned registration material |
| `examples/policies-only.yaml` | Four policies for an existing Central/configuration controller in the release namespace |
| `examples/ztvp.yaml` | The ZTVP integration, including Vault-backed ExternalSecrets, OIDC, resource sizing, and scoped policies |

Render a profile using Helm.

```bash
helm template acs . --namespace security -f examples/hub.yaml
```

Use the published package through a VP cluster-group Application after that version has been released.

```yaml
clusterGroup:
  applications:
    acs:
      name: acs
      namespace: security
      argoProject: hub
      repoURL: https://charts.validatedpatterns.io
      chart: acs
      chartVersion: 0.1.0
      extraValueFiles:
        - /overrides/values-acs.yaml
```

For development, the cluster-group multi-source mechanism also supports a Git chart source. Set `repoURL` to the chart Git repository, `path: .`, and `chartVersion` to a tested Git commit, and omit `chart`. The pattern repository remains the source of values files.

The chart defaults to Central only. Supply a Secret named `central-admin-password` in the release namespace with a `password` key, or set `central.adminPassword.secretName`. The RHACS Operator derives its authentication material. The chart never generates passwords during rendering. When `central.adminPassword.externalSecret.enabled` is true, configure its `remoteRef` and `secretStoreRef`. ESO must already be installed. The remote value is mapped to the operator's required `password` key.

For administrator-password rotation with an existing Secret, create a separately named Secret with the new `password`, change `central.adminPassword.secretName`, and wait for the Application to reach Synced/Healthy. Verify that the new credential works and the old credential is rejected before retiring the old Secret. Keeping the old Secret until verification permits rollback by restoring its reference. This complete rotation and rollback sequence passed on RHACS 4.11.9. Supply credential values through your secret-management tooling, not Git or command-line literals.

For an unchanged Secret name, update its data (or external source) and trigger operator reconciliation through a versioned change to `central.customize.annotations`, such as `acs.validatedpatterns.io/password-revision`. Changing only the referenced Secret did not promptly update authentication in the lab. The annotation method follows the upstream operator rotation test and may roll operator-managed workloads; the full ESO/Vault rotation sequence still requires live validation. Verify both authentication outcomes and Application convergence. Do not patch the operator-generated `central-htpasswd` Secret from a chart job.

OIDC is optional. Configure `oidc.issuer`, `oidc.clientId`, and a client Secret reference, plus explicit `roleMappings`. The consuming pattern creates the identity-provider client and its role claims. The job manages the exact provider named by `oidc.name`, adopts an existing provider with that name and type, and reconciles its desired settings. It records its configuration fingerprint and managed role mappings in `<release>-oidc-state`. It removes mappings it previously managed when they are removed from values, while preserving other mappings. A partial failure can be retried without creating a second provider.

Set `oidc.providerEnabled: false` to disable the managed provider through the API while keeping reconciliation enabled. Setting `oidc.enabled: false` stops reconciliation and retains existing API configuration. Changing the managed provider name requires a documented migration of the old provider and state. The chart does not delete identity-provider configuration during uninstall.

Bootstrap connects to `jobs.centralEndpoint`, which defaults to `https://central.<release-namespace>.svc:443`, matching the operator-generated certificate. It verifies the server with the public `ca.pem` projected from the operator-generated `central-tls` Secret. An alternative CA Secret and key can be supplied. `jobs.tls.insecureSkipVerify` is an explicit opt-in for a test environment. Trust of the external OIDC issuer is configured on Central by the consuming pattern. The job does not restart Central to repair trust configuration.

The browser endpoint and sensor endpoint have separate settings. `securedCluster.centralEndpoint` takes precedence and uses `host:port` syntax. For a local Central, the chart can derive it from the configured passthrough route and `global.localClusterDomain`. The reencrypt route is used for browser login. OIDC discovers the actual route hostname unless `oidc.uiEndpoint` is supplied. ConsoleLink can be enabled with an explicit URL or a derived route hostname.

Local registration uses `securedCluster.registration.mode: create`. It recognizes CRS enrollment Secrets (`tls-cert-sensor`, `tls-cert-collector`, and `tls-cert-admission-control`) as well as complete legacy init-bundle Secret sets. The job verifies the existing SecuredCluster identity, preserves complete enrollment TLS Secrets, and reuses a valid existing CRS. New CRS credentials use the extended RHACS API, allow one registration, and expire after `validitySeconds`, which defaults to one hour. A unique registration name allows a retry after a lost API response without revoking other registrations. A generated CRS that was never persisted can remain in Central until it expires.

For `registration.mode: existing`, supply a `cluster-registration-secret` Secret with the `crs` key, or retain the operator-generated enrollment TLS Secrets. Provision one registration credential for each remote cluster through your existing delivery mechanism. A remote cluster does not need Central administrator credentials. Live enrollment health should be checked in Central after deployment. Existing Secrets alone do not prove an active connection.

Policies are disabled by default. The four definitions extracted from ZTVP are listed below.

| Resource name | Behavior |
| --- | --- |
| `stop-suspicious-exec` | Runtime process detection with pod-kill enforcement |
| `prevent-runtime-privilege-escalation` | Runtime privilege-escalation indicators with pod-kill enforcement |
| `deployments-should-have-at-least-one-egress-network-policy-as-code` | Alert on missing egress NetworkPolicy |
| `deployments-should-have-at-least-one-ingress-network-policy-as-code` | Alert on missing ingress NetworkPolicy |

Set `policies.defaults.scope` to the intended workload namespaces or selectors. An unrestricted scope requires `allowClusterWide: true`. Each item can override fields through `spec`, including its individual scope and `disabled` flag. `enabled: false` removes that Kubernetes policy resource from the desired manifests. `spec.disabled: true` retains the resource and disables the policy in Central. Policy deletion is reconciled by the Config as Code controller and its finalizer, so keep Central available while deleting policies. Config as Code must remain enabled when these policies are managed.

```yaml
policies:
  enabled: true
  defaults:
    scope:
      - namespace: payments
  items:
    stop-suspicious-exec:
      spec:
        disabled: true
    prevent-runtime-privilege-escalation:
      enabled: false
```

Other policy names are supported when their `spec` supplies the required SecurityPolicy fields. Built-in definitions remain selected unless individually disabled or removed through Helm values merging.

Operator settings use their CR field names under `central` and `securedCluster`. The values schema rejects unsupported fields in these maps and accepts VP's additional shared top-level values. Storage belongs under `central.db.persistence` and `central.scannerV4.db.persistence`. The former `central.persistence` field is unused by RHACS 4.11. Existing-claim names can be supplied through `persistentVolumeClaim.claimName`. Review storage changes against the live PVCs before an upgrade.

| Current ZTVP value | Shared chart value or behavior |
| --- | --- |
| Central chart `clusterName` and secured chart `clusterName` | One `securedCluster.clusterName` |
| Root `scanner.scannerV4` | `central.scannerV4` using operator fields such as `scannerComponent` and `scaling` |
| Root `integration.keycloak` | `oidc`, plus independent `jobs` and `serviceAccount` settings |
| Root `sensor`, `admissionControl`, and collector settings | `securedCluster.sensor`, `securedCluster.admissionControl`, and `securedCluster.perNode` |
| Hardcoded policy namespace scopes | `policies.defaults.scope` or per-policy `spec.scope` |
| `central.adminPassword.useExternalSecret` | `central.adminPassword.externalSecret.enabled` |
| Unused image, init-bundle, network-policy, and Quay switches | Omitted from the shared interface |
| Custom htpasswd patch job | Operator-managed password processing |

The ZTVP profile preserves its effective Central and SecuredCluster settings and the four policy specs. It explicitly sets the existing CR names. Release-derived resource names are the generic default. ConsoleLink names include the namespace, and the chart creates no cluster-wide bootstrap RBAC. Job permissions include Secret creation because Kubernetes cannot restrict `create` by resource name. Read/update access is restricted to the needed named resources. Generated registration and OIDC state Secrets are retained for subsequent syncs and upgrades.

SecurityPolicy rendering omits `disabled: false` and includes empty scope-selector objects, matching the RHACS 5.0 config controller's normalization. Explicit `disabled: true` and all nonempty selectors are preserved. These defaults have the same policy meaning and are accepted by the RHACS 4.11 schema; matching the controller prevents continuous Argo CD drift.

The chart applies RBAC and script configuration at wave 32, optional ExternalSecrets at wave 36, Central at 41, local registration at 43, OIDC reconciliation at 44, SecuredCluster and ConsoleLink at 46, and policies at 51. Jobs wait for authenticated Central availability. Operator/CRD installation, namespace creation, and identity-provider readiness remain the consuming pattern's responsibility.

For an existing ZTVP installation, preserve the CR names, actual PVC names, Secret references, and policy names. Pause parent and child automation, orphan the three former Applications without cascading deletion, and adopt their resources into the new Application. Verify Argo tracking before restoring automation. Application deletion finalizers can delete workloads even when automated pruning is disabled. Keep the previous chart revision and a supported Central backup for rollback.

Run the local checks with Python 3.9 or newer and Helm 3 or 4.

```bash
python3 -m pip install -r tests/requirements.txt
make test
helm package .
```

The suite validates profile rendering, operator schemas, ZTVP semantic parity, endpoint and scope overrides, deterministic rendering, bounded jobs, registration recovery, OIDC rotation and partial failures, and credential-safe errors. CI runs with Helm 3.19.0 and 4.2.2. `scripts/validate_cluster.py` performs read-only readiness checks for the ZTVP profile. Image scanning, OIDC login, runtime enforcement, and remote enrollment require separate live tests.

Release by pushing a version tag that matches `Chart.yaml`. The publication workflow runs the tests before calling the VP publisher. It uses organization GitHub App secrets through `secrets: inherit`, and publication is limited to `validatedpatterns/acs-chart`. The repository does not generate tags automatically, which avoids relying on a `GITHUB_TOKEN` tag push to trigger another workflow. The current VP publisher does not produce chart signatures.

The original templates and policies come from [validatedpatterns/layered-zero-trust](https://github.com/validatedpatterns/layered-zero-trust) at `16197e73602b067c4c08e4f27349fb5e2c06c2a2`, under the Apache License 2.0. Test schema provenance is recorded in `tests/schemas/README.md`.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| central.adminPassword.externalSecret.enabled | bool | `false` |  |
| central.adminPassword.externalSecret.name | string | `""` |  |
| central.adminPassword.externalSecret.refreshInterval | string | `"1h"` |  |
| central.adminPassword.externalSecret.remoteRef.key | string | `""` |  |
| central.adminPassword.externalSecret.remoteRef.property | string | `""` |  |
| central.adminPassword.externalSecret.secretStoreRef | object | `{}` |  |
| central.adminPassword.secretName | string | `"central-admin-password"` | Existing Secret containing a password key. The RHACS Operator handles hashing. |
| central.configAsCode.configAsCodeComponent | string | `"Enabled"` |  |
| central.customize | object | `{}` |  |
| central.db | object | `{}` |  |
| central.egress.connectivityPolicy | string | `"Online"` |  |
| central.enabled | bool | `true` |  |
| central.exposure | object | `{"loadBalancer":{"enabled":false,"port":443},"route":{"enabled":true,"host":"","reencrypt":{"enabled":true,"host":""}}}` | The following maps use RHACS Central CR field names directly. |
| central.monitoring.openshift.enabled | bool | `true` |  |
| central.name | string | `""` | Empty uses a release-derived name. Set explicitly when adopting an existing CR. |
| central.resources | object | `{}` |  |
| central.scanner.scannerComponent | string | `"Disabled"` |  |
| central.scannerV4.scannerComponent | string | `"Enabled"` |  |
| central.tls | object | `{}` |  |
| consoleLink.enabled | bool | `false` |  |
| consoleLink.name | string | `""` |  |
| consoleLink.section | string | `"Security"` |  |
| consoleLink.text | string | `"Advanced Cluster Security"` |  |
| consoleLink.url | string | `""` | Explicit URL, or derived from configured route host and global.localClusterDomain. |
| externalSecrets.apiVersion | string | `"external-secrets.io/v1"` |  |
| fullnameOverride | string | `""` |  |
| global | object | `{"localClusterDomain":"","localClusterName":"","pattern":"","secretStore":{"kind":"ClusterSecretStore","name":""}}` | Optional conveniences supplied by the Validated Patterns framework. |
| jobs.activeDeadlineSeconds | int | `1200` |  |
| jobs.backoffLimit | int | `2` |  |
| jobs.centralEndpoint | string | `""` | Empty derives https://central.<release-namespace>.svc:443, covered by Central's certificate. |
| jobs.image | string | `"registry.redhat.io/openshift4/ose-cli-rhel9:v4.20"` | Includes Python 3 and oc. Set a digest in environments that require immutable images. |
| jobs.imagePullPolicy | string | `"IfNotPresent"` |  |
| jobs.imagePullSecrets | list | `[]` |  |
| jobs.nodeSelector | object | `{}` |  |
| jobs.requestTimeoutSeconds | int | `30` |  |
| jobs.resources.limits.cpu | string | `"200m"` |  |
| jobs.resources.limits.memory | string | `"256Mi"` |  |
| jobs.resources.requests.cpu | string | `"50m"` |  |
| jobs.resources.requests.memory | string | `"64Mi"` |  |
| jobs.retryIntervalSeconds | int | `5` |  |
| jobs.timeoutSeconds | int | `900` |  |
| jobs.tls.caSecretKey | string | `"ca.pem"` |  |
| jobs.tls.caSecretName | string | `"central-tls"` | Only the public CA key is projected from the operator-generated Secret. |
| jobs.tls.insecureSkipVerify | bool | `false` |  |
| jobs.tolerations | list | `[]` |  |
| nameOverride | string | `""` |  |
| oidc.claimMappings.email | string | `"email"` |  |
| oidc.claimMappings.groups | string | `"groups"` |  |
| oidc.claimMappings.name | string | `"preferred_username"` |  |
| oidc.claimMappings.roles | string | `"roles"` |  |
| oidc.clientId | string | `""` |  |
| oidc.clientSecret.externalSecret.enabled | bool | `false` |  |
| oidc.clientSecret.externalSecret.name | string | `""` |  |
| oidc.clientSecret.externalSecret.refreshInterval | string | `"1h"` |  |
| oidc.clientSecret.externalSecret.remoteRef.key | string | `""` |  |
| oidc.clientSecret.externalSecret.remoteRef.property | string | `""` |  |
| oidc.clientSecret.externalSecret.secretStoreRef | object | `{}` |  |
| oidc.clientSecret.secretKey | string | `"client-secret"` |  |
| oidc.clientSecret.secretName | string | `"acs-oidc-client"` |  |
| oidc.enabled | bool | `false` |  |
| oidc.issuer | string | `""` |  |
| oidc.name | string | `"OIDC"` | Exact provider name managed by the job, including when adopting an existing provider. |
| oidc.providerEnabled | bool | `true` |  |
| oidc.roleMappings | list | `[]` | Each mapping has key, value, and roleName. Removed chart-managed mappings are removed. |
| oidc.uiEndpoint | string | `""` | Browser hostname, without a scheme. Empty discovers the configured Central route. |
| policies.defaults.allowClusterWide | bool | `false` |  |
| policies.defaults.scope | list | `[]` | Explicit workload scopes are required unless allowClusterWide is true. |
| policies.enabled | bool | `false` |  |
| policies.items | object | `{"deployments-should-have-at-least-one-egress-network-policy-as-code":{"enabled":true,"spec":{}},"deployments-should-have-at-least-one-ingress-network-policy-as-code":{"enabled":true,"spec":{}},"prevent-runtime-privilege-escalation":{"enabled":true,"spec":{}},"stop-suspicious-exec":{"enabled":true,"spec":{}}}` | Built-in definitions can be overridden with spec. Additional names need a full spec. |
| rbac.create | bool | `true` |  |
| securedCluster.admissionControl | object | `{"bypass":"BreakGlassAnnotation","contactImageScanners":"DoNotScanInline","enforcement":"Enabled","listenOnCreates":true,"listenOnEvents":true,"listenOnUpdates":true,"timeoutSeconds":20}` | The following maps use RHACS SecuredCluster CR field names directly. |
| securedCluster.auditLogs.collection | string | `"Auto"` |  |
| securedCluster.centralEndpoint | string | `""` | host:port. Combined installations may derive this from the passthrough route. |
| securedCluster.clusterName | string | `""` | Required when enabled, unless global.localClusterName is supplied. |
| securedCluster.customize | object | `{}` |  |
| securedCluster.enabled | bool | `false` |  |
| securedCluster.monitoring.openshift.enabled | bool | `true` |  |
| securedCluster.name | string | `""` |  |
| securedCluster.perNode.collector.collection | string | `"CORE_BPF"` |  |
| securedCluster.perNode.taintToleration | string | `"TolerateTaints"` |  |
| securedCluster.registration.mode | string | `"existing"` | existing uses a supplied CRS or TLS Secrets. create generates local CRS. |
| securedCluster.registration.validitySeconds | int | `3600` | Generated CRS is limited to one registration and expires after this interval. |
| securedCluster.scanner | object | `{}` |  |
| securedCluster.scannerV4 | object | `{}` |  |
| securedCluster.sensor | object | `{}` |  |
| securedCluster.tls.additionalCAs | list | `[]` |  |
| serviceAccount.create | bool | `true` |  |
| serviceAccount.name | string | `""` |  |
