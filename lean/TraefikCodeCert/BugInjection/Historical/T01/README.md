# T01_GHSA-m3gr-xf9r-m4pm

- **Advisory:** `GHSA-m3gr-xf9r-m4pm`
- **Upstream Fix Commit (`v3.8.3` ancestor):** `91b05e57bfa6c59d2785aece2eed72c1f36185cf`
- **Target Files:** `pkg/provider/file/file.go`
- **Reverse Patch:** `patches/T01_file_mtls_unreadable_ca.diff`
- **Canonical Witness Token:** `WITNESS_T01_FILE_MTLS_UNREADABLE_CA`
- **Summary:** File provider ignored unreadable CA files (continue) instead of retaining them to fail closed
