# T12_GHSA-wggr-xpvg-397w

- **Advisory:** `GHSA-wggr-xpvg-397w`
- **Upstream Fix Commit (`v3.8.3` ancestor):** `e1c7efe58a88481a5f956e12f6a87cb1ccf523ac`
- **Target Files:** `pkg/provider/kubernetes/crd/kubernetes.go`, `pkg/provider/kubernetes/crd/kubernetes_http.go`, `pkg/provider/kubernetes/gateway/kubernetes.go`, `pkg/provider/kubernetes/ingress/kubernetes.go`
- **Reverse Patch:** `patches/T12_k8s_cross_provider_ns.diff`
- **Canonical Witness Token:** `WITNESS_T12_K8S_CROSS_PROVIDER_NS`
- **Summary:** Kubernetes providers typed CrossProviderNamespaces as []string instead of *[]string, collapsing explicit empty [] into nil allow-all
