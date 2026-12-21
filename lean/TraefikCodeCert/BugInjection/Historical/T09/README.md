# T09_GHSA-jh7r-pf92-7jp8

- **Advisory:** `GHSA-jh7r-pf92-7jp8`
- **Upstream Fix Commit (`v3.8.3` ancestor):** `c1ddad81f6741fee001615f299d8df7623dff73f`
- **Target Files:** `pkg/middlewares/compress/acceptencoding.go`
- **Reverse Patch:** `patches/T09_accept_encoding_alloc_amp.diff`
- **Canonical Witness Token:** `WITNESS_T09_ACCEPT_ENCODING_ALLOC_AMP`
- **Summary:** parseAcceptableEncodings appended duplicate entries per repeated token without deduplication, causing O(N) heap amplification
