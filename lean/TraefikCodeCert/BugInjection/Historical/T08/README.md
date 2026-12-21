# T08_GHSA-53qr-784g-cj35

- **Advisory:** `GHSA-53qr-784g-cj35`
- **Upstream Fix Commit (`v3.8.3` ancestor):** `30800cf13bf30eb36587b6b23eded474d4102050`
- **Target Files:** `pkg/proxy/fast/connpool.go`, `pkg/proxy/fast/proxy.go`
- **Reverse Patch:** `patches/T08_fastproxy_ntlm_pool_leak.diff`
- **Canonical Witness Token:** `WITNESS_T08_FASTPROXY_NTLM_POOL_LEAK`
- **Summary:** FastProxy lacked stickyConnPools isolation, returning NTLM/Negotiate-authenticated backend sockets to the global shared idle pool
