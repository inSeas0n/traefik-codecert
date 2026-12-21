import TraefikCodeCert

/-
  Challenge.lean — Palomar 5-Kernel Challenge Umbrella for TraefikCodeCert (`traefik/traefik v3.8.3`).
  Restates all 12 advisory soundness theorems, unified master soundness, and 12/12 BugInjection disproofs
  as anonymous `example`s and pins fully-qualified `#print axioms` strictly `<= {propext}`
  (ZERO Classical.choice, ZERO Quot.sound, ZERO sorryAx).
-/

open TraefikCodeCert.Spec.TlsIsolation
open TraefikCodeCert.Spec.HeaderFirewall
open TraefikCodeCert.Spec.NtlmPool
open TraefikCodeCert.Spec.BoundsSandbox
open TraefikCodeCert.Spec.SecuritySpec
open TraefikCodeCert.BugInjection.Historical.T10

example (mode : ClientAuthMode) (cas : List CaEntry) : SpecT01_FileCaFailClosed mode cas :=
  TraefikCodeCert.Proofs.TlsIsolationProofs.t01_file_ca_fail_closed_sound mode cas

example (initOpt : Nat) : SpecT02_EntrypointTlsIsolation initOpt :=
  TraefikCodeCert.Proofs.TlsIsolationProofs.t02_entrypoint_tls_isolation_sound initOpt

example (r1 r2 : RouterTlsBinding) : SpecT03_TrailingDotConflict r1 r2 :=
  TraefikCodeCert.Proofs.TlsIsolationProofs.t03_trailing_dot_conflict_sound r1 r2

example (ctx : TcpTlsCtx) : SpecT04_TcpTlsHandshakeBounded ctx :=
  TraefikCodeCert.Proofs.TlsIsolationProofs.t04_tcp_tls_handshake_bounded_sound ctx

example (ts : List TrailerEntry) : SpecT05_RequestTrailersStripped ts :=
  TraefikCodeCert.Proofs.HeaderFirewallProofs.t05_request_trailers_stripped_sound ts

example (s : ServerReqFacts) (c1 c2 : ClientForgedHeaders) : SpecT06_IngressAuthIdentityDerived s c1 c2 :=
  TraefikCodeCert.Proofs.HeaderFirewallProofs.t06_ingress_auth_identity_derived_sound s c1 c2

example (ctx : KerberosReqCtx) : SpecT07_ProxyAuthConnectionBound ctx :=
  TraefikCodeCert.Proofs.NtlmPoolProofs.t07_proxy_auth_connection_bound_sound ctx

example : SpecT08_FastProxyPoolIsolation :=
  TraefikCodeCert.Proofs.NtlmPoolProofs.t08_fast_proxy_pool_isolation_sound

example (items : List AcceptItem) (supported : List Nat) : SpecT09_AcceptEncodingBounded items supported :=
  TraefikCodeCert.Proofs.BoundsSandboxProofs.t09_accept_encoding_bounded_sound items supported

example (k : Nat) : SpecT10_CompressMemoryCapped k :=
  TraefikCodeCert.Proofs.BoundsSandboxProofs.t10_compress_memory_capped_sound k

example (dirStack : List Nat) (p : GuestPath) (symlinks : List GuestPath) :
    SpecT11_WasmRootConfinement dirStack p symlinks :=
  TraefikCodeCert.Proofs.BoundsSandboxProofs.t11_wasm_root_confinement_sound dirStack p symlinks

example (nsId : Nat) : SpecT12_K8sEmptyCrossProviderDenyAll nsId :=
  TraefikCodeCert.Proofs.BoundsSandboxProofs.t12_k8s_empty_cross_provider_deny_all_sound nsId

example
    (mode : ClientAuthMode) (cas : List CaEntry)
    (initOpt : Nat)
    (r1 r2 : RouterTlsBinding)
    (tctx : TcpTlsCtx)
    (ts : List TrailerEntry)
    (s : ServerReqFacts) (c1 c2 : ClientForgedHeaders)
    (kctx : KerberosReqCtx)
    (items : List AcceptItem) (supported : List Nat)
    (k : Nat)
    (dirStack : List Nat) (p : GuestPath) (symlinks : List GuestPath)
    (nsId : Nat) :
    SpecT01_FileCaFailClosed mode cas ∧
    SpecT02_EntrypointTlsIsolation initOpt ∧
    SpecT03_TrailingDotConflict r1 r2 ∧
    SpecT04_TcpTlsHandshakeBounded tctx ∧
    SpecT05_RequestTrailersStripped ts ∧
    SpecT06_IngressAuthIdentityDerived s c1 c2 ∧
    SpecT07_ProxyAuthConnectionBound kctx ∧
    SpecT08_FastProxyPoolIsolation ∧
    SpecT09_AcceptEncodingBounded items supported ∧
    SpecT10_CompressMemoryCapped k ∧
    SpecT11_WasmRootConfinement dirStack p symlinks ∧
    SpecT12_K8sEmptyCrossProviderDenyAll nsId :=
  TraefikCodeCert.Proofs.MasterSoundness.traefik_v3_8_3_master_soundness
    mode cas initOpt r1 r2 tctx ts s c1 c2 kctx items supported k dirStack p symlinks nsId

example :
    ¬ (∀ (mode : ClientAuthMode) (cas : List CaEntry),
      hasUnreadableEntry cas = true →
      evalTlsCaConsumer mode (loadCaFiles_buggy_T01 cas) = .failClosedUnreadable) :=
  TraefikCodeCert.BugInjection.Historical.T01.t01_disproof_buggy_violates_spec

example :
    ¬ (∀ (initOpt newOpt : Nat),
      (resolveRouter2TlsStep (initEpTlsHeap_buggy_T02 initOpt) newOpt).r1Opt = initOpt) :=
  TraefikCodeCert.BugInjection.Historical.T02.t02_disproof_buggy_violates_spec

example :
    ¬ (∀ r1 r2 : RouterTlsBinding,
      r1.host.labels = r2.host.labels → r1.tlsOption ≠ r2.tlsOption →
      detectTlsConflict_buggy_T03 r1 r2 = true) :=
  TraefikCodeCert.BugInjection.Historical.T03.t03_disproof_buggy_violates_spec

example :
    ¬ (∀ ctx : TcpTlsCtx,
      ctx.isHttpsForwarder = false → 0 < ctx.epReadTimeoutMs →
      evalTcpTlsHandshake_buggy_T04 ctx ≠ .unboundedHang) :=
  TraefikCodeCert.BugInjection.Historical.T04.t04_disproof_buggy_violates_spec

example :
    ¬ (∀ ts : List TrailerEntry, allTrailerValuesEmpty (stripOutTrailers_buggy_T05 ts) = true) :=
  TraefikCodeCert.BugInjection.Historical.T05.t05_disproof_buggy_violates_spec

example :
    ¬ (∀ (s : ServerReqFacts) (c1 c2 : ClientForgedHeaders),
      buildAuthForwardHeaders_buggy_T06 s c1 = buildAuthForwardHeaders_buggy_T06 s c2) :=
  TraefikCodeCert.BugInjection.Historical.T06.t06_disproof_buggy_violates_spec

example :
    ¬ (∀ ctx : KerberosReqCtx,
      ctx.hasConnCtx = true →
      (hasConnBoundScheme ctx.authHeaders = true ∨ hasConnBoundScheme ctx.proxyAuthHeaders = true) →
      selectKerberosPool_buggy_T07 ctx = .dedicatedSticky) :=
  TraefikCodeCert.BugInjection.Historical.T07.t07_disproof_buggy_violates_spec

example :
    ¬ (∀ r : FastProxyReq,
      allSocketsUntaintedBool (fastProxyStep_buggy_T08 initFastPoolState r).sharedIdle = true) :=
  TraefikCodeCert.BugInjection.Historical.T08.t08_disproof_buggy_violates_spec

example :
    ¬ (∀ (items : List AcceptItem) (supported : List Nat),
      (parseAcceptableEncodings_buggy_T09 items supported).length ≤ supported.length) :=
  TraefikCodeCert.BugInjection.Historical.T09.t09_disproof_buggy_violates_spec

example :
    ¬ (brotliWithinCap witnessT10Brotli = true ∧ zstdWithinCap witnessT10Zstd = true) :=
  TraefikCodeCert.BugInjection.Historical.T10.t10_disproof_buggy_violates_spec

example :
    ¬ (∀ (dir : List Nat) (p : GuestPath) (syms : List GuestPath),
      wasmOpen_buggy_T11 dir p syms ≠ .escapedHost) :=
  TraefikCodeCert.BugInjection.Historical.T11.t11_disproof_buggy_violates_spec

example :
    ¬ (∀ nsId : Nat, isCrossProviderNsAllowed_buggy_T12 .explicitEmpty nsId = false) :=
  TraefikCodeCert.BugInjection.Historical.T12.t12_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t01_file_ca_fail_closed_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t01_file_ca_fail_closed_sound

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t02_entrypoint_tls_isolation_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t02_entrypoint_tls_isolation_sound

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t03_trailing_dot_conflict_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t03_trailing_dot_conflict_sound

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t04_tcp_tls_handshake_bounded_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t04_tcp_tls_handshake_bounded_sound

/-- info: 'TraefikCodeCert.Proofs.HeaderFirewallProofs.t05_request_trailers_stripped_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.HeaderFirewallProofs.t05_request_trailers_stripped_sound

/-- info: 'TraefikCodeCert.Proofs.HeaderFirewallProofs.t06_ingress_auth_identity_derived_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.HeaderFirewallProofs.t06_ingress_auth_identity_derived_sound

/-- info: 'TraefikCodeCert.Proofs.NtlmPoolProofs.t07_proxy_auth_connection_bound_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.NtlmPoolProofs.t07_proxy_auth_connection_bound_sound

/-- info: 'TraefikCodeCert.Proofs.NtlmPoolProofs.t08_fast_proxy_pool_isolation_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.NtlmPoolProofs.t08_fast_proxy_pool_isolation_sound

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t09_accept_encoding_bounded_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t09_accept_encoding_bounded_sound

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t10_compress_memory_capped_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t10_compress_memory_capped_sound

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t11_wasm_root_confinement_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t11_wasm_root_confinement_sound

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t12_k8s_empty_cross_provider_deny_all_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t12_k8s_empty_cross_provider_deny_all_sound

/-- info: 'TraefikCodeCert.Proofs.MasterSoundness.traefik_v3_8_3_master_soundness' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.MasterSoundness.traefik_v3_8_3_master_soundness

/-- info: 'TraefikCodeCert.BugInjection.Historical.T01.t01_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T01.t01_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T02.t02_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T02.t02_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T03.t03_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T03.t03_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T04.t04_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T04.t04_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T05.t05_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T05.t05_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T06.t06_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T06.t06_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T07.t07_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T07.t07_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T08.t08_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T08.t08_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T09.t09_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T09.t09_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T10.t10_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T10.t10_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T11.t11_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T11.t11_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T12.t12_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T12.t12_disproof_buggy_violates_spec
