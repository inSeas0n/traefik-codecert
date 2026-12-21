# T03_GHSA-9657-c2gv-wjpj

- **Advisory:** `GHSA-9657-c2gv-wjpj`
- **Upstream Fix Commit (`v3.8.3` ancestor):** `7d22f5cfe12bfae2a644f3a972db423919482fa1`
- **Target Files:** `pkg/server/aggregator.go`
- **Reverse Patch:** `patches/T03_fqdn_trailing_dot_conflict.diff`
- **Canonical Witness Token:** `WITNESS_T03_FQDN_TRAILING_DOT_CONFLICT`
- **Summary:** findConflictingRouters omitted strings.TrimSuffix(domain, '.') so example.com and example.com. skipped conflict detection
