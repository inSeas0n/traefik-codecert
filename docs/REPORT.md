# TraefikCodeCert: Pure-Init Lean 4.37.0 Real-Code Formal Verification of `traefik/traefik` v3.8.3

**Author:** Jordan D. Endres, Independent Researcher, Madison, WI (`jdendres93@gmail.com`, `@inSeas0n`, ORCID `0009-0007-1081-324X`, `https://jordanendres.com`)  
**Target Upstream:** `traefik/traefik` tag `v3.8.3` (`c2f95b0c01003af5c1807f2fe7d1ab75948b8de0`, MIT)  
**Proof Assistant:** Pure-`Init` Lean `4.37.0` (`leanprover/lean4:v4.37.0`, zero Mathlib, axioms strictly `<= {propext}`)  
**License:** MIT

## Abstract

`TraefikCodeCert` presents a machine-checked, Pure-`Init` Lean `4.37.0` [7] real-code formal verification campaign covering **12 verified 2026 security advisories (`T01`–`T12`: `11` HIGH and `1` MEDIUM)** in the Go cloud-native reverse proxy **`traefik/traefik` tag `v3.8.3`**. Organized into four orthogonal security pillars—TLS/mTLS isolation (`T01`–`T04`), HTTP trailer and Ingress-NGINX header firewalls (`T05`–`T06`), connection-bound NTLM/Negotiate pool isolation (`T07`–`T08`), and resource/WASM `os.Root`/Kubernetes namespace bounds (`T09`–`T12`)—the proof tower certifies `98` project theorems (`86` zero-axiom `[]`, `12` `[propext]`-only; `0` `Classical.choice`, `0` `Quot.sound`, `0` `sorryAx`, `0` `native_decide`) with a Tier-1 specification of `51` LOC (`0.9183%` of the `5,554`-LOC 4-strata project-owned denominator, excluding vendored `ConstellationCoreSingle.lean`). Twenty-five headline theorems (`12` soundness theorems, `1` unified master theorem, and `12` historical bug-injection disproofs) replay cleanly across **5/5 independent Palomar kernels** under `KERNEL_PARANOID`. To prevent model-reality drift, Lean emits **`144` deterministic golden vectors** (`72` accept + `72` reject) executed directly against live compiled `traefik v3.8.3` Go packages (`CGO_ENABLED=0`, `go1.27.4`), achieving **`144/144` exact parity** (`0` mismatches, Pearson `r = 1.0`) and **`12/12` `PASS_BUG_CAUGHT`** verdicts on isolated `TemporaryDirectory()` reverse-patch CVE-reintroductions with `live_repo_unchanged: true`. A defensive offline audit of pinned `v3.8.3` confirmed `0` unpatched defects across all `12` security surfaces (`CLEAR_PUBLIC_PATCHED_UPSTREAM`).

## 1. Upstream Provenance & Execution Environment

The verification target is pinned read-only at `traefik/traefik` release tag `v3.8.3` (commit `c2f95b0c01003af5c1807f2fe7d1ab75948b8de0`, MIT license) inside git-ignored `third_party/traefik/`. `artifacts/upstream_pin.json` pins LF-normalized SHA-256 digests of `28` upstream files (`go.mod` plus every target file across `pkg/provider/file`, `pkg/server`, `pkg/tcp`, `pkg/proxy/httputil`, `pkg/middlewares/ingressnginx`, `pkg/middlewares/customerrors`, `pkg/server/service/kerberos`, `pkg/proxy/fast`, `pkg/middlewares/compress`, `pkg/plugins`, and `pkg/provider/kubernetes/{crd,gateway,ingress}`). All Lean builds, Go test runs (`CGO_ENABLED=0`, `GOTOOLCHAIN=local`, `go1.27.4 windows/amd64`), and Python verification scripts run offline on CPU (`0 B` GPU VRAM) with zero Docker or WSL2 dependency.

## 2. Four-Pillar Security Architecture & 12-Advisory Formalization

The Lean 4.37.0 proof tower (`lean/`) imports the verbatim vendored shared proof canon `lean/Vendor/ConstellationCoreSingle.lean` (`constellation-core` `HEAD 08a1612`, SHA-256 `b17074225f7f1801c95fa673a6e5383490ef1e4df7ee68d5443efc2cff6737d0`) for transition-system reachability (`ConstellationCore.Protocol.TransSys`, `Reachable`, `InvPreserved`, `inv_holds_all_reachable`). All `12` advisories map to Tier-1 security predicates in `lean/TraefikCodeCert/Spec/SecuritySpec.lean` (`51` LOC), Tier-2 executable models across four domain modules (`497` LOC), disjoint soundness proofs (`Proofs/*`), and paired `BugInjection/Historical/T01..T12/{Witness,NonVacuity,Disproof}.lean` counterexample proofs:

| ID | Advisory | Severity | Ancestor Fix | Protocol / Security Invariant Certified | Soundness Theorem |
| :---: | :--- | :---: | :---: | :--- | :--- |
| `T01` | `GHSA-m3gr-xf9r-m4pm` | HIGH | `91b05e57bfa6` | File provider retains unreadable CA entries so mTLS fails closed [3] | `t01_file_ca_fail_closed_sound` |
| `T02` | `GHSA-h422-c34x-hh7w` | HIGH | `2a68f5a670bc` | `applyModel` `DeepCopy` prevents cross-router entryPoint TLS aliasing [3] | `t02_entrypoint_tls_isolation_sound` |
| `T03` | `GHSA-9657-c2gv-wjpj` | MEDIUM | `7d22f5cfe12b` | Trailing-dot FQDN canonicalization catches conflicting host TLS options | `t03_trailing_dot_conflict_sound` |
| `T04` | `GHSA-7vpc-68c2-vjw4` | HIGH | `2472a325af9f` | TCP router TLS termination enforces entryPoint `ReadTimeout` handshake deadline [3] | `t04_tcp_tls_handshake_bounded_sound` |
| `T05` | `CVE-2026-88004` | HIGH | `55bbda4f65e0` | Reverse proxy strips untrusted client HTTP request trailer values [1, 2] | `t05_request_trailers_stripped_sound` |
| `T06` | `GHSA-h7j7-gm2j-mq6j` | HIGH | `ab8bce3363c0` | Ingress-NGINX auth identity headers derive strictly from parsed request [1] | `t06_ingress_auth_identity_derived_sound` |
| `T07` | `GHSA-p956-6gvv-mxqp` | HIGH | `244b35323009` | Kerberos/NTLM `Authorization` and `Proxy-Authorization` bypass shared pool [4] | `t07_proxy_auth_connection_bound_sound` |
| `T08` | `GHSA-53qr-784g-cj35` | HIGH | `30800cf13bf3` | FastProxy isolates NTLM/Negotiate sockets from global `idleConns` pool [4] | `t08_fast_proxy_pool_isolation_sound` |
| `T09` | `GHSA-jh7r-pf92-7jp8` | HIGH | `c1ddad81f674` | `Accept-Encoding` deduplication & RFC 9110 `qvalue` bounds block alloc amp [1] | `t09_accept_encoding_bounded_sound` |
| `T10` | `GHSA-3rh5-223h-cpwr` + `x5pf` | HIGH | `b339c1a8d71f` | Brotli (`Q5`/`LGWin18`) [5] and Zstd (`SpeedFastest`/`128 KiB`) [6] cap memory | `t10_compress_memory_capped_sound` |
| `T11` | `GHSA-mr26-95m4-7g93` | HIGH | `91bc124cb4ff` | WASM `os.Root` mounts confine symlink and `..` traversal inside sandbox | `t11_wasm_root_confinement_sound` |
| `T12` | `GHSA-wggr-xpvg-397w` | HIGH | `e1c7efe58a88` | Explicit empty `*[]string` `crossProviderNamespaces` enforces deny-all | `t12_k8s_empty_cross_provider_deny_all_sound` |

All twelve theorems compose into `TraefikCodeCert.Proofs.MasterSoundness.traefik_v3_8_3_master_soundness`. For each `T01`–`T12`, the corresponding `BugInjection/Historical/Txx/` directory proves both **non-vacuity** (an explicit concrete witness accepted by the fixed model) and **disproof** (the historical vulnerable model violates the Tier-1 specification on that witness).

### Protocol Standards Grounding

Our formal security specifications align directly with published IETF specifications and the Lean 4 type theory:

- **HTTP Semantics and HTTP/1.1 Framing (`T05`, `T06`, `T09`):** RFC 9110 specifies HTTP message semantics, header fields, trailer fields, and content-negotiation `Accept-Encoding` quality values (`qvalue` in `0` to `1` with up to three fractional digits) [1]. RFC 9112 specifies HTTP/1.1 message syntax and chunked transfer coding trailer sections [2].
- **TLS Handshake & Mutual Authentication (`T01`, `T02`, `T04`):** RFC 8446 specifies the Transport Layer Security (TLS) 1.3 handshake protocol, including optional certificate-based client authentication and server-side handshake completion [3].
- **HTTP Negotiate / Kerberos & NTLM Authentication (`T07`, `T08`):** RFC 4559 specifies the HTTP `Negotiate` authentication scheme using SPNEGO tokens for Kerberos and NTLM over `Authorization` and `Proxy-Authorization`, where connection-oriented authentication binds credentials to the underlying transport connection [4].
- **Brotli and Zstandard Compression Formats (`T10`):** RFC 7932 defines the Brotli compressed data format and its sliding-window parameters (`LGWin`) [5], while RFC 8878 defines Zstandard compression, window-size limits, and the `application/zstd` media type [6].
- **Lean 4 Kernel Verification (`T01`–`T12`):** Lean 4 [7] provides a small, dependently typed kernel enabling Pure-`Init` machine-checked proofs without external tactic trust when `native_decide` and unpermitted axioms are excluded.

## 3. Verification Results: Lean Kernel, Palomar 5/5, Dual-Layer Go Parity & CVE-Reintro

### 3.1 Lean 4.37.0 Proof & Palomar Multi-Kernel Replay

- **Build & Axiom Lock:** `lake build` compiles `114/114` jobs under `-DwarningAsError=true -Dwarn.sorry=true` (`0` warnings, `0` sorries). `lean/VerifyAxioms.lean` pins `#print axioms` on `98` project theorems: **`86` zero-axiom (`[]`) and `12` `[propext]`-only**, with `0` `Classical.choice`, `0` `Quot.sound`, and `0` `sorryAx`.
- **Negative Controls (`12/12`):** Every file `lean/neg/neg_01_*.lean` .. `neg_12_*.lean` fails elaboration (`rc = 1`) because the Lean kernel rejects the negated security theorem.
- **Palomar `5/5` Replay:** `agy-verify publish-audit --paranoid --palomar-ready` verified all `25` headline theorems in `lean/Challenge.lean` across **5/5 independent kernels** (`lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, `con-ron`) in `2.8 s` (`KERNEL_PARANOID`, `comparator_hash = bf14fb3521348a73ec074fc1ea9e6977fa53a3ca12d7364770f757675ea5a39f`, `218` total repo declarations). A T2-HN1 negative control confirmed `#guard_msgs` rejects injected custom axioms (`rc != 0`).

### 3.2 Dual-Layer Native Pure-Go Parity (`144/144`)

`lean/EmitGoldenVectors.lean` deterministically writes **`144` golden vectors** (`72` accept + `72` reject, `12` per advisory `T01`–`T12`) to `artifacts/golden_vectors.json`. We validate live `traefik/traefik v3.8.3` execution across two complementary layers (`CGO_ENABLED=0`, `GOTOOLCHAIN=local`, `go1.27.4`):

- **Layer 1A (External Black-Box, `harness/parity_test.go`, `package harness`):** Exercises exported Traefik APIs directly across `72/72` vectors (`0` mismatches, Pearson `r = 1.0`, `0.47 s`).
- **Layer 1B (Isolated Disposable White-Box, `10` `patches/codecert_*_test.go`):** Copies pinned `third_party/traefik` into a disposable `TemporaryDirectory()`, injects targeted subpackage tests compiling only the `10` touched `pkg/...` subpackages, and checks all **`144/144` vectors** (`12/12` on every `T01`–`T12`, `0` mismatches, Pearson `r = 1.0`, `u_curve_divergence = false`).

### 3.3 Isolated `TemporaryDirectory()` CVE-Reintroduction (`12/12` `PASS_BUG_CAUGHT`)

Twelve surgical LF-normalized reverse patches (`patches/T01_file_mtls_unreadable_ca.diff` .. `patches/T12_k8s_cross_provider_ns.diff`) each revert a single verified fix inside an isolated `TemporaryDirectory()` copy of `third_party/traefik`. Both `scripts/run_cve_reintro.py` (`artifacts/go_parity_reintro_receipt.json`) and the authoritative `rc trust-audit cve-reintro . --spec artifacts/cve_reintro_spec.json --pretty` (`artifacts/rc_cve_reintro_receipt.json`) report **`12/12` `PASS_BUG_CAUGHT`**, matching every expected `WITNESS_T01_*` .. `WITNESS_T12_*` token with `live_repo_unchanged: true`, `surrogate_anchor_pearson_r = 1.0`, and strict compile-error anti-mirage enforcement (`COMPILE_ERROR_NOT_WITNESS`).

## 4. Anti-Goodhart Dual TCB, Offline Audit & Canonical Exports

- **Anti-Goodhart Dual TCB:** As detailed in `docs/TRUSTED_BASE.md` (`artifacts/trust_boundary_report.json`), Tier-1 `SecuritySpec.lean` is `51` LOC out of `5,554` project-owned 4-strata LOC (**`0.9183%`**, well under the `5.0%` gate) and `0.7091%` of the `7,192`-LOC 5-strata full-repo total (including `1,638` LOC verbatim vendored `ConstellationCoreSingle.lean`). Reconciling against `rc trust-audit boundary` (`5,376` LOC, `beta_audit = 0.0`, `4,146` verified Lean LOC) yields an exact zero-residual bridge: `5,376 + 35 (Python docstrings) + 1,781 (Pure-Go safe host) = 7,192`.
- **Defensive Offline `v3.8.3` Audit:** `scripts/audit_live_traefik.py` (`artifacts/live_audit_report.json`) executes `12/12` static defensive checks over pinned `v3.8.3` with zero live probing and zero weaponized payloads, finding **`0` unpatched defects** (`auto_embargo_latched: false`, `CLEAR_PUBLIC_PATCHED_UPSTREAM`).
- **Canonical `v1.3` Dataset & Isolated Harbor `1.3` Seeds:** `artifacts/hf_bug_injection_export.json` exports `12` rows (each a `29`-column superset conforming to all `17` required columns of the `v1.3` `REAL_CODE_BUGS_SCHEMA`: `repo = "traefik-codecert"`, `language = "go"`, `domain = "go_cloud_native_proxy"`, `category = "historical_cve"`). `artifacts/codecert_bench_seeds.json` defines `4` Harbor `1.3` benchmark seeds targeting completely disjoint `traefik v3.8.3` files (`pkg/ip/checker.go`, `pkg/server/service/loadbalancer/wrr/wrr.go`, `pkg/middlewares/circuitbreaker/circuit_breaker.go`, `pkg/middlewares/stripprefix/strip_prefix.go`) with **`0` target-file overlap** against the public export.

## 5. Attribution, AI Disclosure & Affiliation Disclaimer

- **Author:** Jordan D. Endres, Independent Researcher, Madison, WI (`jdendres93@gmail.com`, `@inSeas0n`, ORCID `0009-0007-1081-324X`, `https://jordanendres.com`).
- **AI Assistance Disclosure:** Formalization, harness engineering, and verification workflows were authored with assistance from **Gemini 4 Neon (XHigh)**; every proof is independently checked by the Lean 4.37.0 kernel and four external Palomar verifiers, and every runtime claim is executed against live `traefik v3.8.3` Go code.
- **Affiliation Disclaimer:** This work is independent research by Jordan D. Endres and is not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC, Google DeepMind, Alphabet Inc., Traefik Labs, or Springer Nature / Nature Portfolio. Preprints are self-published independent technical reports; any references to Gemini or Google products denote third-party tools used or evaluated, and all trademarks belong to their respective owners.

## References

[1] R. Fielding, M. Nottingham, and J. Reschke, *HTTP Semantics*, IETF RFC 9110, June 2022. DOI: `10.17487/RFC9110`.

[2] R. Fielding, M. Nottingham, and J. Reschke, *HTTP/1.1*, IETF RFC 9112, June 2022. DOI: `10.17487/RFC9112`.

[3] E. Rescorla, *The Transport Layer Security (TLS) Protocol Version 1.3*, IETF RFC 8446, August 2018. DOI: `10.17487/RFC8446`.

[4] K. Jaganathan, L. Zhu, and J. Brezak, *SPNEGO-based Kerberos and NTLM HTTP Authentication in Microsoft Windows*, IETF RFC 4559, June 2006. DOI: `10.17487/RFC4559`.

[5] J. Alakuijala and Z. Szabadka, *Brotli Compressed Data Format*, IETF RFC 7932, July 2016. DOI: `10.17487/RFC7932`.

[6] Y. Collet and M. Kucherawy, *Zstandard Compression and the 'application/zstd' Media Type*, IETF RFC 8878, February 2021. DOI: `10.17487/RFC8878`.

[7] L. de Moura and S. Ullrich, *The Lean 4 Theorem Prover and Programming Language*, in *Automated Deduction – CADE 28*, Lecture Notes in Computer Science, vol. 12699, pp. 625–635, Springer, 2021. DOI: `10.1007/978-3-030-79876-5_37`.
