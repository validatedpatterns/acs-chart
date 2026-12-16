The JSON files contain the unmodified OpenAPI schemas from StackRox 4.11.5, commit `6879301b18bbb3421c37b58733879842e78b069e`.

| File | Upstream source |
| --- | --- |
| Central.json | `operator/config/crd/bases/platform.stackrox.io_centrals.yaml` |
| SecuredCluster.json | `operator/config/crd/bases/platform.stackrox.io_securedclusters.yaml` |
| SecurityPolicy.json | `operator/bundle/manifests/config.stackrox.io_securitypolicies.yaml` |

These schemas are test fixtures. The chart relies on the RHACS Operator to install its CRDs. The tests close structured spec objects to catch fields that Kubernetes would otherwise prune.

`../ztvp-baseline.json` contains the effective Central, SecuredCluster, and four policy specs rendered from `validatedpatterns/layered-zero-trust` at `16197e73602b067c4c08e4f27349fb5e2c06c2a2`. The obsolete `Central.spec.central.persistence` field is excluded because RHACS 4.11 documents it as unused. Tests account for the explicit Config as Code setting and explicit `disabled: false` policy defaults.
