# Independent Blind Security & Formal-Verification Review: TraefikCodeCert (Re-Audit)

## Overall Verdict

**`APPROVE_WITH_MINOR_NOTES`** *(conditional on running the planned final 2-pass `SHA256SUMS.txt` seal step prior to commit so `.github/workflows/ci.yml:28-29` passes)*

Direct read-only re-inspection of every modified Lean, Go, Python, artifact, and documentation file confirms that **H2**, **H3**, **M1–M3**, and **L1–L2** from the initial blind review have been genuinely remediated and rebuilt:
- All compiled `.olean` artifacts (`TlsIsolation`, `BoundsSandbox`, `TlsIsolationProofs`, `BoundsSandboxProofs`, `T01/Disproof`, `T11/Disproof`, `Challenge`, `VerifyAxioms`, `EmitGoldenVectors`), `artifacts/golden_vectors.json`, `artifacts/go_parity_reintro_receipt.json`, `artifacts/trust_boundary_report.json`, `artifacts/rc_trust_boundary_receipt.json`, `artifacts/live_audit_report.json`, and `artifacts/hf_bug_injection_export.json` are fresh and match live read-only recomputation identically.
- Zero `sorry`, `admit`, `axiom`, `native_decide`, `unsafe`, `partial`, `implemented_by`, `extern`, `Classical.choice`, or `Quot.sound` exist in `lean/` (excluding comments in vendored `ConstellationCoreSingle.lean` and kernel-failing negative controls in `lean/neg/`).
- Exact theorem alignment holds (`98/98` public theorems axiom-pinned in `lean/VerifyAxioms.lean` [`86` `[]` + `12` `[propext]`], `25/25` headline theorems in `lean/Challenge.lean`, `comparator.json`, `comparator/traefik.json`, and `formalization.yaml`; `comparator_hash` valid).
- Dual-TCB arithmetic reconciles with zero residual: `51 / 5,554 = 0.9183%` (4-strata project-owned, excluding verbatim `1,638`-LOC `lean/Vendor/ConstellationCoreSingle.lean`), `7,192` full-repo (5-strata), and `rc` bridge `5,376 + 35 (Python docstrings) + 1,781 (Pure-Go safe host) = 7,192`.
- Zero CRLF endings, zero workstation-path leaks, all UX byte budgets satisfied (`README.md` `7,868 B`, `llms.txt` `2,528 B`, `AGENTS.md` `1,951 B`), and zero stale count or terminology discrepancies across docs, metadata, and hero SVGs.

## Critical / High Findings

**None** *(H2 and H3 verified resolved; H1 `SHA256SUMS.txt` is generated in the final 2-pass `agy-verify publish-audit --write-sha256sums` seal step before commit).*

### Verification of Prior High Remediations
- **H2 (`harness/parity_test.go:143-145, 188-241, 299-322, 377-447`) — VERIFIED RESOLVED:**
  - `T08` configures `MaxIdleConnsPerHost: 10` and measures live backend TCP socket identity (`r.RemoteAddr`) across two distinct frontend contexts (`ctx1` with vector auth headers, `ctx2` unauthenticated). Non-NTLM vectors reuse the shared idle socket (`addr2 == addr1`, `gotIsolated = false`), while NTLM/Negotiate vectors force a fresh backend dial (`addr2 != addr1`, `gotIsolated = true`), genuinely failing if `T08` is reintroduced.
  - `T04_V12` exercises `tcp.TLSHandler` with `HandshakeTimeout: 0` over `net.Pipe()`.
  - `T06` injects forged `X-Original-URL` and `X-Original-URI` headers and asserts `gotURI == wantOrig && gotURI != "/forged/bypass"`. All Layer 1A cases (`T04`–`T09`) compute `ys` strictly from measured Go outcomes via `b2f(...)`.
- **H3 (`T11` & `T01` semantic alignment) — VERIFIED RESOLVED:**
  - **`T11` (`lean/TraefikCodeCert/Spec/BoundsSandbox.lean:180-215`, `lean/TraefikCodeCert/Proofs/BoundsSandboxProofs.lean:350-389`, `T11/{Witness,NonVacuity,Disproof}.lean`, `lean/neg/neg_11_*.lean`, `lean/EmitGoldenVectors.lean:371-393`, `patches/codecert_plugins_test.go:103,135-189`):** Added `parentDir` (`[] => []`, `_ :: parent => parent`) matching `path.Dir(rel)` in `pkg/plugins/wasip_mounts.go:286` in both `resolveUnderRoot` and `wasmOpen_buggy_T11`. A root-level symlink `link_out -> ../outside` now evaluates to `.errPerm` (fixed) and `.escapedHost` (buggy), matching `T11/Witness.lean:10-11` and `T11_V04`. `T11_V03` verifies nested symlink escape `sub/link_esc -> ../../outside`, `patches/codecert_plugins_test.go:135-141` checks `wazero` `rootPath` leading-`/` behavior, and `docs/TRUSTED_BASE.md` documents the `wasip` vs. `wazero` distinction.
  - **`T01` (`lean/TraefikCodeCert/Spec/TlsIsolation.lean:31-87`, `lean/TraefikCodeCert/Proofs/TlsIsolationProofs.lean:62-66`, `T01/{NonVacuity,Disproof}.lean`, `lean/neg/neg_01_*.lean`, `lean/EmitGoldenVectors.lean:73-100`, `patches/codecert_file_test.go:103-176`):** `ClientAuthMode` (`.defaultOmitted`, `.noClientCert`, `.requireAndVerifyClientCert`) and `CaEvalVerdict` (`.failClosedEmptyCa`) mirror `pkg/tls/tlsmanager.go:474-514`. `T01/Disproof.lean` proves the exact `.openNoClientAuth` silent-open bypass under `.defaultOmitted`, `t01_empty_cas_no_client_auth` pins all three empty-CA cases, `T01_V12` uses `.defaultOmitted`, and `patches/codecert_file_test.go` verifies CA retention on both `ClientAuth.CAFiles` and HTTP `ServersTransport.RootCAs`.

## Medium / Low Findings & Modeling Caveats

- **Pre-Release Seal Gate (Tracked — H1):** `.github/workflows/ci.yml:28-29` runs `sha256sum -c SHA256SUMS.txt`, fulfilled by the final 2-pass `agy-verify publish-audit --write-sha256sums` seal step prior to commit.
- **Minor Doc/Comment Nits (Low):**
  1. `docs/TRUSTED_BASE.md` updated `stickyConns` -> `dedicatedIdle` to match `lean/TraefikCodeCert/Spec/NtlmPool.lean:79`.
  2. `scripts/export_hf_bugs.py` docstring refers to the 17-column `v1.3` schema while emitting the 29-column superset satisfying all 17 required columns (`docs/REPORT.md` and `llms.txt` explicitly document the 29-column superset).
- **Documented Modeling & Multi-Site Scope Caveats (Accurately Disclosed):** `docs/TRUSTED_BASE.md` explicitly discloses every pillar's abstraction boundary (`T01` TCP `ServersTransport.RootCAs`, `T02` `aliased : Bool`, `T03` opaque `List Nat` labels, `T04` static `manager.go` wiring audit, `T06` `customerrors` scope, `T07` `AuthScheme` enum, `T08` monotonic socket pool, `T10` two-level memory upper-bound step functions + single-shot live `TotalAlloc` ceilings, `T11` Unix-only `wasip_mounts.go` vs. `wazero` `rootPath`, and `T12` `*[]string` ABI preservation across `crd`/`gateway`/`ingress`).

## Surface-by-Surface Audit Matrix

| Surface | Files / Lines Re-Inspected | Status | Verification Summary |
| :--- | :--- | :---: | :--- |
| **Lean Tier-1 & Tier-2 Specs** | `lean/TraefikCodeCert/Spec/{SecuritySpec,TlsIsolation,BoundsSandbox}.lean` | PASS | `T01` matches `tlsmanager.go:474-514`; `T11` `parentDir` fixes symlink off-by-one; `0` forbidden tokens; `51` Tier-1 LOC, `497` Tier-2 LOC. |
| **Lean Proofs, BugInjection & Neg Controls** | `lean/TraefikCodeCert/Proofs/{TlsIsolationProofs,BoundsSandboxProofs}.lean`, `T01/*`, `T11/*`, `lean/neg/neg_{01,11}_*.lean` | PASS | Fresh `.olean` builds; `T01` disproof proves `.openNoClientAuth` under `.defaultOmitted`; `T11` disproof uses single-`..` escape; `98/98` theorems `<= {propext}` (`86` `[]` + `12` `[propext]`). |
| **Challenge, Comparator & Formalization** | `lean/Challenge.lean`, `lean/VerifyAxioms.lean`, `comparator.json`, `comparator/traefik.json`, `formalization.yaml` | PASS | Exact `25/25` headline alignment, valid `comparator_hash`, `CertComb` overstatement removed. |
| **Layer 1A Black-Box Go Harness** | `harness/parity_test.go:1-483` | PASS | Live TCP socket-reuse isolation for `T08`, live `T04_V12` handshake, forged-header `T06` check, measured `ys` via `b2f(...)`. |
| **Layer 1B White-Box Go Tests** | `patches/codecert_file_test.go:1-178`, `patches/codecert_plugins_test.go:1-189` | PASS | `T01` checks both `ClientAuth.CAFiles` and HTTP `ServersTransport.RootCAs`; `T11` checks `wazero` `rootPath` `/hello.txt`, `sub/link_esc`, `link_out`, `link_abs`, and `Symlink == EPERM`. |
| **Runner & Audit Scripts** | `scripts/{trust_audit,run_go_witness,run_cve_reintro,export_hf_bugs}.py` | PASS | `LEAN_FORBIDDEN_RE` scans `unsafe`/`partial`/`implemented_by`/`extern`; `try/finally` unlink in `run_go_witness.py`; `.olean` + `VerifyAxioms.lean` check in `run_cve_reintro.py`. |
| **Dual-TCB, Receipts & Exports** | `artifacts/{trust_boundary_report,rc_trust_boundary_receipt,go_parity_reintro_receipt,rc_cve_reintro_receipt,golden_vectors,live_audit_report,hf_bug_injection_export}.json` | PASS | Exact live parity across all recomputed JSON artifacts (`51 / 5,554 = 0.9183%`, `7,192` full-repo, `5,376 + 35 + 1,781 = 7,192`, `144/144` vectors, `12/12` `PASS_BUG_CAUGHT`). |
| **Docs, Metadata, SVGs & CI** | `docs/{TRUSTED_BASE,REPORT}.md`, `README.md`, `llms.txt`, `CITATION.cff`, `.zenodo.json`, `codemeta.json`, `assets/hero-*.svg`, `.github/workflows/ci.yml` | PASS_WITH_NOTES | All 6 doc inaccuracies resolved, `0.9183%`/`5,554`/`7,192` synced everywhere, RFC 4559 author corrected (`K. Jaganathan`), `0` CRLF / path leaks; `SHA256SUMS.txt` generated in final 2-pass seal. |
