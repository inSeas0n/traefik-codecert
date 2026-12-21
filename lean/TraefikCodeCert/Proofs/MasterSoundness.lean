/-
  TraefikCodeCert.Proofs.MasterSoundness — Unified 4-Pillar, 12-Advisory Soundness Certificate
  Target: `traefik/traefik v3.8.3` (`c2f95b0c01003af5c1807f2fe7d1ab75948b8de0`)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, <= {propext}).
-/
import TraefikCodeCert.Spec.SecuritySpec
import TraefikCodeCert.Proofs.TlsIsolationProofs
import TraefikCodeCert.Proofs.HeaderFirewallProofs
import TraefikCodeCert.Proofs.NtlmPoolProofs
import TraefikCodeCert.Proofs.BoundsSandboxProofs

namespace TraefikCodeCert.Proofs.MasterSoundness

open TraefikCodeCert.Spec.TlsIsolation
open TraefikCodeCert.Spec.HeaderFirewall
open TraefikCodeCert.Spec.NtlmPool
open TraefikCodeCert.Spec.BoundsSandbox
open TraefikCodeCert.Spec.SecuritySpec
open TraefikCodeCert.Proofs.TlsIsolationProofs
open TraefikCodeCert.Proofs.HeaderFirewallProofs
open TraefikCodeCert.Proofs.NtlmPoolProofs
open TraefikCodeCert.Proofs.BoundsSandboxProofs

/-- Master 4-Pillar, 12-Advisory Soundness Certificate for `traefik/traefik v3.8.3`. -/
theorem traefik_v3_8_3_master_soundness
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
  ⟨ t01_file_ca_fail_closed_sound mode cas
  , t02_entrypoint_tls_isolation_sound initOpt
  , t03_trailing_dot_conflict_sound r1 r2
  , t04_tcp_tls_handshake_bounded_sound tctx
  , t05_request_trailers_stripped_sound ts
  , t06_ingress_auth_identity_derived_sound s c1 c2
  , t07_proxy_auth_connection_bound_sound kctx
  , t08_fast_proxy_pool_isolation_sound
  , t09_accept_encoding_bounded_sound items supported
  , t10_compress_memory_capped_sound k
  , t11_wasm_root_confinement_sound dirStack p symlinks
  , t12_k8s_empty_cross_provider_deny_all_sound nsId ⟩

end TraefikCodeCert.Proofs.MasterSoundness
