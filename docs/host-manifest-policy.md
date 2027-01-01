# Host manifest policy scope ([#1335](https://github.com/kubescape/kubevuln/issues/1335))

Only host `ContainerProfile` objects in kubevuln's [configured storage namespace](https://github.com/kubescape/kubevuln/blob/cb77b4202f1e94956afae1caa5241a58b19759ad/cmd/http/main.go#L141-L146)
can trigger a host scan. Kubevuln rejects other host profiles before reading inventory.
The `host` namespace in the [workload ID](https://github.com/kubescape/kubevuln/blob/cb77b4202f1e94956afae1caa5241a58b19759ad/adapters/v1/securityexception_match.go#L461-L472)
is synthetic. Put namespaced `SecurityException` objects alongside the host profile.

## Why kubevuln checks ownership

[Node-agent](https://github.com/kubescape/node-agent/blob/26112579862e265ebfee1feac37a5c87536198aa/pkg/containerprofilemanager/v1/lifecycle.go#L134-L168)
writes host profiles in its own namespace. Helm uses `ksNamespace` for both the
[agent](https://github.com/kubescape/helm-charts/blob/a04a7f61a7ce26986100f786d6638232ad38dccb/charts/kubescape-operator/templates/node-agent/daemonset.yaml#L10-L14)
and [scanner configuration](https://github.com/kubescape/helm-charts/blob/a04a7f61a7ce26986100f786d6638232ad38dccb/charts/kubescape-operator/templates/configs/cloudapi-configmap.yaml#L26-L37).
[Storage keys Kubernetes profiles by namespace and name](https://github.com/kubescape/storage/blob/2e7163e2b473e10c944f8dcd5f8f63d21a762137/pkg/registry/file/sqlite.go#L366-L379),
and the operator [watches all namespaces](https://github.com/kubescape/operator/blob/240b05c3e028159f9423ff99968f2639b3b6afd8/watcher/containerprofilewatcher.go#L172-L205)
while [filtering host profiles as `host`](https://github.com/kubescape/operator/blob/240b05c3e028159f9423ff99968f2639b3b6afd8/utils/containerprofile.go#L33-L42).
Neither enforces one profile namespace per node.

[#1331](https://github.com/kubescape/kubevuln/pull/1331) aligned local and backend
exception lookup. Without an ownership check, two namespaces can apply different policies to the
same [node inventory](https://github.com/kubescape/kubevuln/blob/cb77b4202f1e94956afae1caa5241a58b19759ad/repositories/host_inventory.go#L46-L58)
and [overwrite the same manifest](https://github.com/kubescape/kubevuln/blob/cb77b4202f1e94956afae1caa5241a58b19759ad/repositories/apiserver.go#L1135-L1146).
Scan order then determines [which findings move from `matches` to `ignoredMatches`](https://github.com/kubescape/kubevuln/blob/cb77b4202f1e94956afae1caa5241a58b19759ad/adapters/v1/securityexception.go#L357-L382).
Profiles with the same [instance slug](https://github.com/kubescape/kubevuln/blob/cb77b4202f1e94956afae1caa5241a58b19759ad/core/services/scan.go#L1304-L1311)
also share the [relevant manifest and optional filtered SBOM](https://github.com/kubescape/kubevuln/blob/cb77b4202f1e94956afae1caa5241a58b19759ad/core/services/scan_host.go#L97-L119).

## Existing results

After upgrading, rescan affected nodes from the storage namespace to refresh
existing results. The [summary references](https://github.com/kubescape/storage/blob/2e7163e2b473e10c944f8dcd5f8f63d21a762137/pkg/apis/softwarecomposition/v1beta1/types.go#L114-L128)
`spec.vulnerabilitiesRef.all` and `.relevant` keep their
[namespace and name](https://github.com/kubescape/kubevuln/blob/cb77b4202f1e94956afae1caa5241a58b19759ad/repositories/apiserver.go#L1149-L1162).
[Kubescape's MCP reader](https://github.com/kubescape/kubescape/blob/618c2ccb77604d63f423f0eaca4c514d49137182/cmd/mcpserver/mcpserver.go#L811-L836)
reads `matches` by manifest namespace and name. [Backend reports](https://github.com/kubescape/kubevuln/blob/cb77b4202f1e94956afae1caa5241a58b19759ad/adapters/v1/backend_host_reporting.go#L79-L92)
retain the cluster-scoped Node identity.
