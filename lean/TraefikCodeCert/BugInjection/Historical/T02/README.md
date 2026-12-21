# T02_GHSA-h422-c34x-hh7w

- **Advisory:** `GHSA-h422-c34x-hh7w`
- **Upstream Fix Commit (`v3.8.3` ancestor):** `2a68f5a670bc87e648a302d848852bf243049fdf`
- **Target Files:** `pkg/server/aggregator.go`
- **Reverse Patch:** `patches/T02_ep_tls_options_aliasing.diff`
- **Canonical Witness Token:** `WITNESS_T02_EP_TLS_OPTIONS_ALIASING`
- **Summary:** applyModel assigned shared m.TLS pointer without DeepCopy, letting router 2 overwrite router 1 TLS config
