# TraefikCodeCert

<!-- fleet:constellation:start -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg" />
  <img alt="TraefikCodeCert: Pure-Init Lean 4.37.0 Formal Verification of traefik/traefik v3.8.3" src="assets/hero-light.svg" width="900" />
</picture>

[![Lean 4.37.0](https://img.shields.io/badge/Lean-4.37.0%20Pure--Init-7627BB.svg)](lean/lean-toolchain)
[![Palomar 5/5](https://img.shields.io/badge/Palomar-5%2F5%20Kernels-137333.svg)](formalization.yaml)
[![Go Parity](https://img.shields.io/badge/Go%20Parity-144%2F144%20(r%3D1.0)-1A56DB.svg)](artifacts/go_parity_reintro_receipt.json)
[![CVE Reintro](https://img.shields.io/badge/CVE--Reintro-12%2F12%20Caught-C5221F.svg)](artifacts/rc_cve_reintro_receipt.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-475467.svg)](LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25482584.svg)](https://doi.org/10.5281/zenodo.25482584)
<!-- fleet:constellation:end -->

`TraefikCodeCert` is a Pure-`Init` Lean `4.37.0` real-code formal verification campaign targeting **`traefik/traefik` tag `v3.8.3`** (`c2f95b0c01003af5c1807f2fe7d1ab75948b8de0`, MIT). It certifies **12 verified 2026 security advisories (`T01–T12`: `11` HIGH + `1` MEDIUM)** across TLS/mTLS isolation, HTTP trailer and Ingress-NGINX header firewalls, connection-bound NTLM/Negotiate pool isolation, and Compress/WASM `os.Root`/Kubernetes namespace bounds.

Every theorem depends strictly on `<= {propext}` (`86` zero-axiom `[]`, `12` `[propext]`-only, `0` `Classical.choice`, `0` `Quot.sound`, `0` `sorryAx`, `0` `native_decide`), replays across **5/5 independent Palomar kernels**, and binds directly to live `traefik v3.8.3` Go code (`CGO_ENABLED=0`) over **144 Lean-emitted golden vectors** (`72` accept + `72` reject across `10` `pkg/...` subpackages, `0` mismatches, `r = 1.0`) and **12/12 isolated `TemporaryDirectory()` CVE-reintroduction diffs**.

## Verified 12-Advisory Four-Pillar Registry (`v3.8.3`)

| ID | Pillar | Advisory | Severity | Ancestor Commit | Target (`pkg/...`) | Witness Token |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| `T01` | TLS/mTLS | `GHSA-m3gr-xf9r-m4pm` | HIGH | `91b05e57bfa6` | `provider/file/file.go` | `WITNESS_T01_FILE_MTLS_UNREADABLE_CA` |
| `T02` | TLS/mTLS | `GHSA-h422-c34x-hh7w` | HIGH | `2a68f5a670bc` | `server/aggregator.go` | `WITNESS_T02_EP_TLS_OPTIONS_ALIASING` |
| `T03` | TLS/mTLS | `GHSA-9657-c2gv-wjpj` | MEDIUM | `7d22f5cfe12b` | `server/aggregator.go` | `WITNESS_T03_FQDN_TRAILING_DOT_CONFLICT` |
| `T04` | TLS/mTLS | `GHSA-7vpc-68c2-vjw4` | HIGH | `2472a325af9f` | `tcp/tls.go`, `router/tcp/manager.go` | `WITNESS_T04_TCP_TLS_HANDSHAKE_TIMEOUT` |
| `T05` | Header | `CVE-2026-88004` | HIGH | `55bbda4f65e0` | `proxy/httputil/proxy.go` | `WITNESS_T05_REQUEST_TRAILER_SMUGGLING` |
| `T06` | Header | `GHSA-h7j7-gm2j-mq6j` | HIGH | `ab8bce3363c0` | `ingressnginx/*`, `customerrors/*` | `WITNESS_T06_INGRESS_NGINX_AUTH_FORGERY` |
| `T07` | NTLM Pool | `GHSA-p956-6gvv-mxqp` | HIGH | `244b35323009` | `service/kerberos/roundtripper.go` | `WITNESS_T07_KERBEROS_PROXY_AUTH_POOL` |
| `T08` | NTLM Pool | `GHSA-53qr-784g-cj35` | HIGH | `30800cf13bf3` | `proxy/fast/{connpool,proxy}.go` | `WITNESS_T08_FASTPROXY_NTLM_POOL_LEAK` |
| `T09` | Bounds | `GHSA-jh7r-pf92-7jp8` | HIGH | `c1ddad81f674` | `compress/acceptencoding.go` | `WITNESS_T09_ACCEPT_ENCODING_ALLOC_AMP` |
| `T10` | Bounds | `GHSA-3rh5-223h-cpwr`+`x5pf` | HIGH | `b339c1a8d71f` | `compress/compress.go` | `WITNESS_T10_COMPRESS_BROTLI_ZSTD_OOM` |
| `T11` | Sandbox | `GHSA-mr26-95m4-7g93` | HIGH | `91bc124cb4ff` | `plugins/{middlewarewasm,wasip*,wazero*}.go` | `WITNESS_T11_WASM_MOUNT_SYMLINK_ESCAPE` |
| `T12` | K8s NS | `GHSA-wggr-xpvg-397w` | HIGH | `e1c7efe58a88` | `kubernetes/{crd,gateway,ingress}/*.go` | `WITNESS_T12_K8S_CROSS_PROVIDER_NS` |

## Anti-Goodhart Dual TCB & Proof Receipts

The Tier-1 security specification ([SecuritySpec.lean](lean/TraefikCodeCert/Spec/SecuritySpec.lean)) is audited strictly against the **4-strata project-owned denominator**, excluding verbatim vendored [ConstellationCoreSingle.lean](lean/Vendor/ConstellationCoreSingle.lean) (`1,638` code LOC, `0` edits, SHA-256 `b17074225f7f1801c95fa673a6e5383490ef1e4df7ee68d5443efc2cff6737d0`):

| Stratum | Scope | Code LOC | 4-Strata % | 5-Strata % |
| :--- | :--- | :---: | :---: | :---: |
| 1. Tier-1 Security Spec | `lean/TraefikCodeCert/Spec/SecuritySpec.lean` | `51` | **`0.9183%`** | `0.7091%` |
| 2. Tier-2 Executable Models | `TlsIsolation`, `HeaderFirewall`, `NtlmPool`, `BoundsSandbox` | `497` | `8.9485%` | `6.9105%` |
| 3. Disjoint Lean Proofs | `Proofs/*`, `BugInjection/*`, `Challenge`, `VerifyAxioms`, `EmitGoldenVectors` | `1,960` | `35.2899%` | `27.2525%` |
| 4. Safe Host (`0` Go `unsafe`) | `harness/*.go`, `patches/*_test.go`, `scripts/*.py`, `tests/*.py` | `3,046` | `54.8434%` | `42.3526%` |
| **Project-Owned Total (4-Strata)** | **68 files (`<= 5.0%` Tier-1 gate PASS)** | **`5,554`** | **`100.00%`** | `77.2247%` |
| 5. Vendored Shared Canon | `lean/Vendor/ConstellationCoreSingle.lean` (`08a1612`) | `1,638` | *(excluded)* | `22.7753%` |
| **Full-Repo Total (5-Strata)** | **69 files (`0` Lean holes, `0` Go `unsafe`)** | **`7,192`** | — | **`100.00%`** |

- **Palomar 5/5 Kernels:** `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, and `con-ron` verified `25` headline theorems in `2.8 s` (`KERNEL_PARANOID`, `palomar_ready: true`).
- **Offline Defensive Audit:** `CLEAR_PUBLIC_PATCHED_UPSTREAM` (`0` unpatched defects across `12` audited surfaces, `auto_embargo_latched: false`). See [TRUSTED_BASE.md](docs/TRUSTED_BASE.md), [REPORT.md](docs/REPORT.md), and [SECURITY.md](SECURITY.md).

## Reproducing From Source

```bash
# Run from the repository root (traefik-codecert/)
git clone --depth 1 --branch v3.8.3 https://github.com/traefik/traefik.git third_party/traefik
(cd third_party/traefik && CGO_ENABLED=0 go mod download)

# 1. Pure-Init Lean 4.37.0 build, 98-theorem axiom lock, 144 golden vectors, and 12/12 neg controls
(cd lean && lake build && lake env lean -D warningAsError=true -D warn.sorry=true VerifyAxioms.lean)
(cd lean && lake env lean -D warningAsError=true -D warn.sorry=true --run EmitGoldenVectors.lean)

# 2. Dual-Layer Pure-Go parity (Layer 1A 72/72 + Layer 1B 144/144) & 12/12 isolated TempDir CVE-reintro
CGO_ENABLED=0 GOTOOLCHAIN=local go test -C harness -v ./...
python -m scripts.run_cve_reintro . --spec artifacts/cve_reintro_spec.json --pretty

# 3. Anti-Goodhart Dual-TCB self-test, offline audit, and Python suite
python -m scripts.trust_audit self-test --pretty
python -m scripts.trust_audit boundary . --pretty
python -m scripts.audit_live_traefik . --pretty
python -m pytest tests/ -v
```

## Attribution, AI Disclosure & Affiliation Disclaimer

- **Author:** Jordan D. Endres, Independent Researcher, Madison, WI (`jdendres93@gmail.com`, `@inSeas0n`, ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X), [jordanendres.com](https://jordanendres.com)).
- **License & AI Disclosure:** Released under the [MIT License](LICENSE). Formalization, harness engineering, and verification workflows were authored with assistance from **Gemini 4 Neon (XHigh)**; every proof is independently checked by the Lean 4.37.0 kernel and four external Palomar verifiers, and every runtime claim is executed against live `traefik v3.8.3` Go code.
- **Affiliation Disclaimer:** This work is independent research by Jordan D. Endres and is not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC, Google DeepMind, Alphabet Inc., Traefik Labs, or Springer Nature / Nature Portfolio. Preprints are self-published independent technical reports; any references to Gemini or Google products denote third-party tools used or evaluated, and all trademarks belong to their respective owners.
