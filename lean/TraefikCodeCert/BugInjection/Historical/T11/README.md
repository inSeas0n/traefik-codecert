# T11_GHSA-mr26-95m4-7g93

- **Advisory:** `GHSA-mr26-95m4-7g93`
- **Upstream Fix Commit (`v3.8.3` ancestor):** `91bc124cb4ffd17beec5f2f5cc17014949c02fa1`
- **Target Files:** `pkg/plugins/middlewarewasm.go`, `pkg/plugins/wasip.go`, `pkg/plugins/wasip_mounts.go`, `pkg/plugins/wazero_mounts.go`
- **Reverse Patch:** `patches/T11_wasm_mount_symlink_escape.diff`
- **Canonical Witness Token:** `WITNESS_T11_WASM_MOUNT_SYMLINK_ESCAPE`
- **Summary:** WASM plugin mounts used raw WithDirMount without os.Root confinement, permitting symlink traversal outside the mount root
