**Cluster prerequisites before the first ACS sync**

Install the RHACS Operator and wait for its CRDs to be established. Before creating Central or SecuredCluster, run the read-only check against the intended context:

```bash
python3 scripts/check_prerequisites.py --context YOUR_CONTEXT --namespace security --policies
```

RHACS 4.11.9 refuses to reconcile a new Central or SecuredCluster when the default `admin` or `edit` ClusterRole permits creating those resources. The operator marks the resource `Tainted=True`, even if its actual creator was trusted. This was observed on the MBP-1095 component-test cluster running OCP 4.22.22 on 14 December 2026. Helm rendering and Argo CD's default health report do not detect this failure.

Follow [RHSB-2026-022](https://access.redhat.com/security/vulnerabilities/RHSB-2026-022) for the permanent OLM remediation. A fixed OCP version supports `OLMConfig.spec.features.roleAggregation.disable`. Check that the API field is present before applying it. The component-test cluster's OLMConfig schema did not expose this field; applying an unknown field cannot implement the fix. Disabling aggregation affects other operators too and belongs to cluster administration, outside this chart.

Before disabling aggregation, give trusted automation explicit permissions to the operator APIs it manages. [The Role/RoleBinding example](../examples/prerequisites/argocd-rbac.yaml) grants ACS API access only in the operand namespace. Substitute the actual controller ServiceAccount and namespaces and apply it through the cluster's administrator-controlled prerequisites. Retain the controller's separately configured access to ordinary chart resources. Do not grant it cluster-wide Secret access to satisfy an admission policy.

[KCS 7151037](https://access.redhat.com/solutions/7151037) also describes admission-policy protection and narrowly scoped exemptions for trusted GitOps controllers. Admission protection and the operator's default-role check are separate: a policy alone does not remove inherited ClusterRole permissions.

For the disposable MBP-1095 lab, four `rbac.authorization.k8s.io/aggregate-to-admin` / `aggregate-to-edit` labels were removed from the OLM-generated Central and SecuredCluster roles after saving the original RBAC. Effective permissions on the default roles were checked before recreating the failed, empty test Central. This is a temporary lab workaround: OLM restored these labels within minutes on the test cluster. Reconciliation or upgrades can do this again. It is not installed by the chart and is not a durable production prerequisite. Re-run the preflight after operator upgrades and before fresh installation.

A tainted resource does not recover merely because RBAC was corrected. Follow the operator's recovery guidance and review its trusted manifest. Never automatically delete a stateful Central to clear this condition. The lab recreation was limited to a failed test resource with no operand workloads or PVCs. Existing installations require a supported backup and a deliberate recovery procedure.

The preflight does not prove all RBAC bindings are safe, check an admission policy, or verify storage, image access, namespace capacity, credentials, or Central readiness. Those checks remain part of deployment validation.

Merge [the RHACS health checks](../examples/prerequisites/argocd-health.yaml) into the managing `ArgoCD.spec.resourceHealthChecks` before deployment, preserving checks for other resource types. VP consumers put the entries under `clusterGroup.argoCD.resourceHealthChecks`. Central and SecuredCluster require both `Deployed=True` and `Available=True`; terminal operator errors report Degraded. SecurityPolicy requires `AcceptedByCentral=True` and a policy ID. These checks prevent an Application from appearing Healthy while its custom resources have failed. Their dependencies follow the chart's sync waves: Central becomes available before registration, and registration precedes SecuredCluster.

RHACS creates cluster-wide operand resources, including `advanced-cluster-security` (ConsolePlugin) and `stackrox` (ValidatingWebhookConfiguration). A second SecuredCluster installation on the same Kubernetes cluster can collide with them. On a reused lab cluster, inspect ownership and references before removing orphaned objects. A different release namespace alone does not isolate the sensor installation from these resources.
