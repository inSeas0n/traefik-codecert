# T05_CVE-2026-88004

- **Advisory:** `CVE-2026-88004`
- **Upstream Fix Commit (`v3.8.3` ancestor):** `55bbda4f65e0f9c533c870983a767a7081126db7`
- **Target Files:** `pkg/proxy/httputil/proxy.go`
- **Reverse Patch:** `patches/T05_request_trailer_smuggling.diff`
- **Canonical Witness Token:** `WITNESS_T05_REQUEST_TRAILER_SMUGGLING`
- **Summary:** httputil rewriteRequestBuilder forwarded untrusted client request trailer values to backends after middleware sanitization
