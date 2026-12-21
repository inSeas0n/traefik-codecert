# Trusted Computing Base & Modeling Boundaries (`TraefikCodeCert`)

This document freezes the exact **Anti-Goodhart Dual-TCB** partition, kernel/axiom guarantees, independent `rc trust-audit boundary` reconciliation, and explicit modeling assumptions for `TraefikCodeCert` targeting **`traefik/traefik` tag `v3.8.3`** (`c2f95b0c01003af5c1807f2fe7d1ab75948b8de0`, MIT).

All counts below are machine-generated from the frozen repository state (`artifacts/trust_boundary_report.json` and `artifacts/rc_trust_boundary_receipt.json`) and enforced continuously by `tests/test_traefik.py`.

## 1. Anti-Goodhart Dual-TCB Accounting (Frozen)

To prevent denominator inflation from vendored shared proof libraries, the Tier-1 specification budget (`<= 5.0%`) is evaluated strictly against the **4-strata project-owned denominator**, completely excluding `lean/Vendor/ConstellationCoreSingle.lean` (`0` edits, upstream `constellation-core` `HEAD 08a1612`, `103,435 B`, `1,984` raw lines, `1,638` code LOC, SHA-256 `b17074225f7f1801c95fa673a6e5383490ef1e4df7ee68d5443efc2cff6737d0`). Both partitions are published transparently below:

| Stratum | Scope | Files | Code LOC | 4-Strata % (Project-Owned) | 5-Strata % (Full-Repo) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **1. Tier-1 Security Spec** | `lean/TraefikCodeCert/Spec/SecuritySpec.lean` | `1` | `51` | **`0.9183%`** (`<= 5.0%` PASS) | `0.7091%` |
| **2. Tier-2 Executable Models** | `Spec/{TlsIsolation,HeaderFirewall,NtlmPool,BoundsSandbox}.lean` | `4` | `497` | `8.9485%` | `6.9105%` |
| **3. Disjoint Lean Proofs** | `Proofs/*`, `BugInjection/*`, `TraefikCodeCert.lean`, `Challenge.lean`, `VerifyAxioms.lean`, `EmitGoldenVectors.lean` | `46` | `1,960` | `35.2899%` | `27.2525%` |
| **4. Safe Host (`0` Go `unsafe`)** | `harness/parity_test.go`, `patches/codecert_*_test.go`, `scripts/*.py`, `tests/test_traefik.py` | `17` | `3,046` | `54.8434%` | `42.3526%` |
| **Project-Owned Total (4-Strata)** | **Authoritative Tier-1 Denominator (Vendor Excluded)** | **`68`** | **`5,554`** | **`100.0000%`** | `77.2247%` |
| **5. Vendored Shared Canon** | `lean/Vendor/ConstellationCoreSingle.lean` (`08a1612`, verbatim) | `1` | `1,638` | *(excluded)* | `22.7753%` |
| **Full-Repo Total (5-Strata)** | **All Verified Lean + Safe Host Source (`0` holes)** | **`69`** | **`7,192`** | — | **`100.0000%`** |

### Per-File Breakdown of Tier-1, Tier-2, Proofs, and Safe Host

| Group | File / Module | Code LOC |
| :--- | :--- | :---: |
| Tier-1 Security Spec | `lean/TraefikCodeCert/Spec/SecuritySpec.lean` | `51` |
| Tier-2 Model (Pillar 1) | `lean/TraefikCodeCert/Spec/TlsIsolation.lean` | `126` |
| Tier-2 Model (Pillar 2) | `lean/TraefikCodeCert/Spec/HeaderFirewall.lean` | `95` |
| Tier-2 Model (Pillar 3) | `lean/TraefikCodeCert/Spec/NtlmPool.lean` | `105` |
| Tier-2 Model (Pillar 4) | `lean/TraefikCodeCert/Spec/BoundsSandbox.lean` | `171` |
| Disjoint Proofs | `Proofs/*` (`792`), `BugInjection/*` (`412`), `TraefikCodeCert.lean` (`12`), `Challenge.lean` (`158`), `VerifyAxioms.lean` (`197`), `EmitGoldenVectors.lean` (`389`) | `1,960` |
| Safe Host (Pure-Go) | `harness/parity_test.go` (`428`) + `10` `patches/codecert_*_test.go` (`1,353`), `0` `unsafe`, `0` CGO, `0` `go:linkname` | `1,781` |
| Safe Host (Python) | `scripts/{audit_live_traefik,export_hf_bugs,run_cve_reintro,run_go_witness,trust_audit}.py` (`1,024`) + `tests/test_traefik.py` (`241`) | `1,265` |
| Vendored Shared Canon | `lean/Vendor/ConstellationCoreSingle.lean` (`0` edits, SHA-256 verified) | `1,638` |

## 2. Exact Zero-Residual Bridge to `rc trust-audit boundary`

Running the independent Connectome scanner `rc trust-audit boundary . --exclude-dir third_party --exclude-dir neg --pretty` (`artifacts/rc_trust_boundary_receipt.json`) yields `PASS_BOUNDARY_WITHIN_BUDGET` (`beta_audit = 0.0`, `sorry_count = 0`, `critical_lean_hole_count = 0`, `boundary_count = 0`). Its totals reconcile to our 5-strata audit with **zero residual**:

| Metric | `rc trust-audit boundary` | `scripts/trust_audit.py` | Reconciliation |
| :--- | :---: | :---: | :--- |
| Lean files scanned | `52` | `52` (`51` project + `1` vendored) | `0` file delta |
| Verified Lean LOC | `4,146` | `4,146` (`51 + 497 + 1,960 + 1,638`) | **`0` Lean LOC delta** |
| Python files / LOC | `6` / `1,230` | `6` / `1,265` | `+35` Python docstring lines counted in `trust_audit.py` |
| Pure-Go files / LOC | `0` *(excluded by `rc`)* | `11` / `1,781` | `+1,781` Pure-Go safe host LOC |
| **Total LOC** | **`5,376`** | **`7,192`** | **`5,376 + 35 + 1,781 = 7,192` (exact zero residual)** |

## 3. Kernel, Axiom, Negative-Control, and Self-Test Guarantees

- **Pure-`Init` Lean `4.37.0` Build:** `lean/lean-toolchain` pins `leanprover/lean4:v4.37.0`; `lean/lakefile.toml` sets `moreLeanArgs = ["-DwarningAsError=true", "-Dwarn.sorry=true"]`; zero Mathlib, zero `sorryAx`, zero `native_decide`, zero `grind`, zero custom `axiom`, zero `unsafe`/`partial`/`implemented_by`/`extern` (all scanned by `scripts/trust_audit.py`). All `114/114` Lake build jobs pass with `0` warnings.
- **Exact `#guard_msgs` Axiom Lock:** `lean/VerifyAxioms.lean` pins `#print axioms` on all **`98` project theorems**: **`86` zero-axiom (`[]`) + `12` `[propext]`-only**, `0` `Classical.choice`, `0` `Quot.sound`, `0` `sorryAx`. Across the entire compiled environment (including vendored `ConstellationCoreSingle.lean` and private helper lemmas), `agy-verify` counts `218` positive declarations.
- **Palomar `5/5` Independent Kernel Replay:** `lean/Challenge.lean` restates and axiom-pins **`25` headline theorems** (`12` per-advisory soundness theorems, `1` unified master soundness theorem, and `12` bug-injection disproofs). All `25` replay across **`5/5` independent Lean kernels** (`lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, `con-ron`; `lean4lean` skipped solely for `v4.37.0` `.olean` header version) under `KERNEL_PARANOID` (`comparator_hash = bf14fb3521348a73ec074fc1ea9e6977fa53a3ca12d7364770f757675ea5a39f`). A negative-control test (Palomar T2-HN1) confirmed that injecting an unpermitted `axiom` into a temporary copy of `Challenge.lean` causes `#guard_msgs` to fail closed (`rc != 0`).
- **Kernel-Failing Negative Controls (`12/12`):** `lean/neg/neg_01_*.lean` through `lean/neg/neg_12_*.lean` (lowercase NTFS-safe filenames) each assert a false security proposition for `T01`–`T12` and fail kernel elaboration with `rc = 1` (``Tactic `decide` proved that the proposition ... is false``).
- **Anti-Mirage Harness Self-Tests (`8/8`):** `python -m scripts.trust_audit self-test` verifies `8/8` hard-negative checks including `FAIL_SILENT_PASS_MIRAGE`, `reject_compile_error_mirage` (`COMPILE_ERROR_NOT_WITNESS`), `reject_corrupt_patch_apply`, and `anti_goodhart_vendor_excluded`.

## 4. Modeling Boundaries & Explicit Assumptions

The Lean 4.37.0 models prove universal algebraic and state-transition invariants over finite/structured abstractions of Traefik's Go implementation, while Dual-Layer Pure-Go execution (`72/72` black-box + `144/144` white-box golden vectors + `12/12` TempDir CVE-reintroduction diffs) binds those abstractions directly to compiled `traefik/traefik v3.8.3` Go packages (`CGO_ENABLED=0`, `GOTOOLCHAIN=local`, `go1.27.4`). We explicitly document the scope and abstractions of every pillar:

1. **Go Runtime & Cryptographic Primitives:** Go's standard library (`crypto/tls`, `crypto/x509`, `net/http`, `os.OpenRoot`), `wazero` WebAssembly JIT/interpreter execution, `brotli`/`zstd` codec internals, and operating-system kernel syscall semantics are part of the trusted execution substrate and are not re-verified in Lean.
2. **Pillar 1 (`T01`–`T04`, TLS/mTLS Isolation):**
   - `T01` (`pkg/provider/file/file.go`): Models `readCA` fail-closed entry retention and aligns `ClientAuthMode` (`defaultOmitted`, `noClientCert`, `requireAndVerifyClientCert`) directly with `pkg/tls/tlsmanager.go:474-514` (where omitted `clientAuthType: ""` enables mTLS when `len(CAFiles) > 0` and falls back to `NoClientCert` when `CAFiles` becomes empty, whereas explicit `RequireAndVerifyClientCert` with empty `CAFiles` fails closed with `.failClosedEmptyCa`). `patches/codecert_file_test.go` verifies retention on both `ClientAuth.CAFiles` and HTTP `ServersTransport.RootCAs` (`TCP` `ServersTransport.RootCAs` uses the identical `readCA` path in `file.go`).
   - `T02` (`pkg/server/aggregator.go`): Models `applyModel` pointer-aliasing (`aliased : Bool`) vs. `DeepCopy` isolation of `EntryPoint.HTTP.TLS` across independent routers via `ConstellationCore.Protocol.TransSys`, proving non-interference on per-router `TLS.Options` mutations.
   - `T03` (`pkg/server/aggregator.go`): Models trailing-dot FQDN canonicalization (`strings.TrimSuffix(..., ".")`) over opaque label lists (`labels : List Nat`) during host TLS-option conflict detection; ASCII case-folding and IDNA/punycode normalization occur upstream of this check.
   - `T04` (`pkg/tcp/tls.go`, `pkg/server/router/tcp/manager.go`): Models handshake deadline enforcement via `handshakeConn` and `entryPoint.ReadTimeout` using abstract integer ticks; actual wall-clock timer accuracy depends on Go's `net.Conn.SetDeadline` scheduler. Both Layer 1A and Layer 1B directly exercise live `tcp.TLSHandler` (including `isHttpsForwarder = true` with `HandshakeTimeout = 0`), while `manager.go`'s `readTimeouts[entryPointName]` map wiring is statically audited in `audit_live_traefik.py` and covered in `T04_tcp_tls_handshake_timeout.diff`.
3. **Pillar 2 (`T05`–`T06`, Header & Trailer Firewalls):**
   - `T05` (`pkg/proxy/httputil/proxy.go`): Models stripping client-supplied request trailer values (`pr.Out.Trailer`) while preserving trailer key presence semantics in Go's `httputil.ReverseProxy`; HTTP/2 frame-level parsing is delegated to `golang.org/x/net/http2`.
   - `T06` (`pkg/middlewares/ingressnginx/*`, `pkg/middlewares/customerrors/custom_errors.go`): Models derivation of `X-Original-URI`, `X-Original-Method`, `X-Real-IP`, `X-Scheme` (taking `trustedXfp` as a server-side input fact), and deletion of `X-Sent-From` strictly from parsed request metadata and pre-rewrite URI context rather than client-forged headers. Layer 1A verifies `ingressnginx.WithRequestURI`/`RequestURI` immutability against forged headers, and Layer 1B directly exercises `pkg/middlewares/ingressnginx/snippet` (`customerrors/custom_errors.go` shares the same `X-Forwarded-Uri` hygiene and is reverted in `T06_ingress_nginx_auth_forgery.diff`).
4. **Pillar 3 (`T07`–`T08`, Connection-Bound NTLM/Negotiate Pool Isolation):**
   - `T07` (`pkg/server/service/kerberos/roundtripper.go`): Upstream refactored `pkg/server/service/roundtripper.go` to `pkg/server/service/kerberos/roundtripper.go` in `v3.8.3`. Both Lean (`AuthScheme` enum abstraction) and Go Layer 1A/1B verify that both `Authorization` and `Proxy-Authorization` `NTLM`/`Negotiate` bypass the shared transport.
   - `T08` (`pkg/proxy/fast/{connpool,proxy}.go`): Models FastProxy connection-pool isolation via `ConstellationCore.Protocol.TransSys` over `FastPoolState` (`sharedIdle` sockets, `dedicatedIdle`, `stuckFrontends`, and `taintedByFrontend : Option Nat`), proving no NTLM/Negotiate-tainted socket ever enters `sharedIdle` (without modeling socket eviction/close transitions or missing `hasConnCtx`). Layer 1A black-box `harness/parity_test.go` directly measures backend TCP socket reuse across two distinct frontend contexts (`addr2 != addr1` for isolated NTLM/Negotiate vs. `addr2 == addr1` for shared-pool reuse), while Layer 1B inspects `stickyPools.get(pool)` and `len(pool.idleConns)`.
5. **Pillar 4 (`T09`–`T12`, Resource Bounds, WASM `os.Root`, and Kubernetes Namespaces):**
   - `T09` (`pkg/middlewares/compress/acceptencoding.go`): Models deduplicated bounded `Accept-Encoding` parsing and RFC 9110 `qvalue` parsing (`[0, 1000]` milli-units) against repeated-token allocation amplification via a constructive pigeonhole proof (`nodup_supported_length_le`).
   - `T10` (`pkg/middlewares/compress/compress.go`): Models per-writer Brotli (`Quality: 5, LGWin: 18`) and Zstd (`SpeedFastest`, concurrency `1`, `LowerEncoderMem: true`, `128 KiB` window) parameter caps using conservative two-level upper-bound step functions (`3,840` vs. `12,288` KiB Brotli; `960` vs. `18,432` KiB Zstd) matching upstream Traefik's documented ceilings (`< 4 MiB` / `< 1 MiB`) against the historical reverted defaults (`Quality: 6, LGWin: 22` Brotli `~11.6 MiB`; `SpeedDefault`/`8 MiB` Zstd). Because upstream `compress.go` hardcodes codec options and pools writers in `sync.Pool`, `patches/codecert_compress_test.go` measures live `runtime.MemStats.TotalAlloc` on the first request served by a fresh `compress.New(...)` handler (`6 MiB` Brotli / `4 MiB` Zstd live ceilings catching the reverted `11.6 MiB` allocation) while evaluating the `12` parametric cap vectors alongside.
   - `T11` (`pkg/plugins/{middlewarewasm,wasip,wasip_mounts,wazero_mounts}.go`): Models symlink traversal relative to each symlink's parent directory (`parentDir cur`, matching `path.Dir(rel)` in `wasip_mounts.go:286`) and parent-segment (`..`) containment under Go `os.OpenRoot`. Note an intentional backend distinction: `wasip_mounts.go:362-365` (`//go:build linux || darwin`) rejects leading `/` via `joinRel` (proved universally in `SpecT11_WasmRootConfinement`), whereas `wazero_mounts.go:242-248` (`rootPath`) strips leading `/` relative to the mount root while still confining all `..` and symlink escapes (`link_out -> ../outside`, `sub/link_esc -> ../../outside`, `link_abs -> <abs_outside>`) via `os.OpenRoot` and returning `EPERM` on guest symlink creation. On Windows, `patches/codecert_plugins_test.go` mounts a CWD-relative temporary directory (`filepath.Rel`) so drive colons (`C:`) do not split Traefik's `:` mount separator, executing real `wazero` WASM (`fixtures/withoutsocket/plugin.wasm`) and `rootFS` parity end to end.
   - `T12` (`pkg/provider/kubernetes/{crd,gateway,ingress}/kubernetes.go`): Upstream `GHSA-wggr-xpvg-397w` changed `CrossProviderNamespaces` from `[]string` to `*[]string` so `nil` (unset) is distinguished from `&[]string{}` (explicit empty deny-all). Reverting the struct field type to `[]string` would break compilation of upstream `kubernetes_test.go` in `./pkg/provider/kubernetes/crd`, which our compile-error anti-mirage guard (`COMPILE_ERROR_NOT_WITNESS`) strictly rejects. Accordingly, `patches/T12_k8s_cross_provider_ns.diff` preserves the `*[]string` Go ABI while surgically reverting `isCrossProviderNamespaceAllowed` across all three Kubernetes providers (`crd`, `gateway`, `ingress`) to `if allowList == nil || len(*allowList) == 0 { return true }`, reproducing the exact empty-list allow-all authorization defect cleanly (`codecert_k8s_crd_test.go` exercises `crd`; `gateway` and `ingress` share the identical reverted helper).

## 5. Attribution, AI Disclosure & Affiliation Disclaimer

- **Author:** Jordan D. Endres, Independent Researcher, Madison, WI (`jdendres93@gmail.com`, `@inSeas0n`, ORCID `0009-0007-1081-324X`, `https://jordanendres.com`).
- **AI Assistance Disclosure:** Formalization, harness engineering, and verification workflows were authored with assistance from **Gemini 4 Neon (XHigh)**; every proof is independently checked by the Lean 4.37.0 kernel and four external Palomar verifiers, and every runtime claim is executed against live `traefik v3.8.3` Go code.
- **Affiliation Disclaimer:** This work is independent research by Jordan D. Endres and is not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC, Google DeepMind, Alphabet Inc., Traefik Labs, or Springer Nature / Nature Portfolio. Preprints are self-published independent technical reports; any references to Gemini or Google products denote third-party tools used or evaluated, and all trademarks belong to their respective owners.
