# T10_GHSA-3rh5-223h-cpwr

- **Advisory:** `GHSA-3rh5-223h-cpwr+GHSA-x5pf-cqh3-2gv8`
- **Upstream Fix Commit (`v3.8.3` ancestor):** `b339c1a8d71fd0ec1e30e9dad7d334598ce23672`
- **Target Files:** `pkg/middlewares/compress/compress.go`
- **Reverse Patch:** `patches/T10_compress_brotli_zstd_oom.diff`
- **Canonical Witness Token:** `WITNESS_T10_COMPRESS_BROTLI_ZSTD_OOM`
- **Summary:** Compress middleware used default Brotli (LGWin 22, >12 MiB) and Zstd (8 MiB window, ~18 MiB) writers enabling unauthenticated OOM
