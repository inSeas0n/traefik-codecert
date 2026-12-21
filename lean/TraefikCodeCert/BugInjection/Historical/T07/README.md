# T07_GHSA-p956-6gvv-mxqp

- **Advisory:** `GHSA-p956-6gvv-mxqp`
- **Upstream Fix Commit (`v3.8.3` ancestor):** `244b3532300971752ce34a8e9df2e60ac21bf981`
- **Target Files:** `pkg/server/service/kerberos/roundtripper.go`
- **Reverse Patch:** `patches/T07_kerberos_proxy_auth_pool.diff`
- **Canonical Witness Token:** `WITNESS_T07_KERBEROS_PROXY_AUTH_POOL`
- **Summary:** Kerberos RoundTripper omitted Proxy-Authorization when checking NTLM/Negotiate, dispatching connection-bound auth on the shared pool
