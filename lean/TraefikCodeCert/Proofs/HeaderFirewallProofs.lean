/-
  TraefikCodeCert.Proofs.HeaderFirewallProofs — Pillar II Proofs (T05–T06)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, <= {propext}).
-/
import TraefikCodeCert.Spec.SecuritySpec

namespace TraefikCodeCert.Proofs.HeaderFirewallProofs

open TraefikCodeCert.Spec.HeaderFirewall
open TraefikCodeCert.Spec.SecuritySpec

/-! ### T05: Reverse-Proxy Request Trailer Stripping Proofs (`pkg/proxy/httputil/proxy.go`) -/

theorem t05_stripOutTrailers_all_empty (ts : List TrailerEntry) :
    allTrailerValuesEmpty (stripOutTrailers ts) = true := by
  induction ts with
  | nil => rfl
  | cons t rest ih =>
    exact ih

theorem t05_stripOutTrailers_preserves_names (ts : List TrailerEntry) :
    trailerNames (stripOutTrailers ts) = trailerNames ts := by
  induction ts with
  | nil => rfl
  | cons t rest ih =>
    show t.nameId :: trailerNames (stripOutTrailers rest) = t.nameId :: trailerNames rest
    exact congrArg (List.cons t.nameId) ih

theorem t05_stripOutTrailers_preserves_length (ts : List TrailerEntry) :
    (stripOutTrailers ts).length = ts.length := by
  induction ts with
  | nil => rfl
  | cons _ rest ih =>
    exact congrArg Nat.succ ih

theorem t05_stripOutTrailers_idempotent (ts : List TrailerEntry) :
    stripOutTrailers (stripOutTrailers ts) = stripOutTrailers ts := by
  induction ts with
  | nil => rfl
  | cons t rest ih =>
    show ({ nameId := t.nameId, values := [] } : TrailerEntry) :: stripOutTrailers (stripOutTrailers rest) =
         ({ nameId := t.nameId, values := [] } : TrailerEntry) :: stripOutTrailers rest
    exact congrArg (List.cons { nameId := t.nameId, values := [] }) ih

theorem t05_member_value_empty (ts : List TrailerEntry) (e : TrailerEntry)
    (hm : e ∈ stripOutTrailers ts) : e.values = [] := by
  induction ts with
  | nil => cases hm
  | cons t rest ih =>
    cases hm with
    | head => rfl
    | tail _ hm' => exact ih hm'

theorem t05_request_trailers_stripped_sound (ts : List TrailerEntry) :
    SpecT05_RequestTrailersStripped ts :=
  ⟨t05_stripOutTrailers_all_empty ts, t05_stripOutTrailers_preserves_names ts⟩

/-! ### T06: Ingress-NGINX Auth Identity Header Derivation Proofs (`ingressnginx` + `snippet`) -/

theorem t06_ingress_auth_identity_derived_sound (s : ServerReqFacts) (c1 c2 : ClientForgedHeaders) :
    SpecT06_IngressAuthIdentityDerived s c1 c2 :=
  ⟨rfl, rfl, rfl⟩

theorem t06_original_uri_preserved_after_rewrite (s : ServerReqFacts) (c : ClientForgedHeaders) :
    (buildAuthForwardHeaders s c).xOriginalUri = s.originalUriId ∧
    (buildAuthForwardHeaders s c).xAuthRequestRedirect = s.originalUriId ∧
    (buildAuthForwardHeaders s c).xOriginalUrlUri = s.originalUriId :=
  ⟨rfl, rfl, rfl⟩

theorem t06_realIp_uses_trusted_xff_when_present (s : ServerReqFacts) (c : ClientForgedHeaders)
    (ip : Nat) (h : s.trustedXffFirstIp = some ip) :
    (buildAuthForwardHeaders s c).xRealIp = ip := by
  unfold buildAuthForwardHeaders deriveRealIp
  rw [h]

theorem t06_realIp_falls_back_to_remote_when_untrusted (s : ServerReqFacts) (c : ClientForgedHeaders)
    (h : s.trustedXffFirstIp = none) :
    (buildAuthForwardHeaders s c).xRealIp = s.remoteIpId := by
  unfold buildAuthForwardHeaders deriveRealIp
  rw [h]

theorem t06_scheme_ignores_ws_upgrade_proto (s : ServerReqFacts) (c : ClientForgedHeaders)
    (h : s.trustedXfp = some .ws ∨ s.trustedXfp = some .wss) :
    (buildAuthForwardHeaders s c).xScheme = connScheme s.connTls := by
  unfold buildAuthForwardHeaders deriveAccessScheme
  cases h with
  | inl hws => rw [hws]
  | inr hwss => rw [hwss]

theorem t06_scheme_uses_trusted_https (s : ServerReqFacts) (c : ClientForgedHeaders)
    (h : s.trustedXfp = some .https) :
    (buildAuthForwardHeaders s c).xScheme = .https := by
  unfold buildAuthForwardHeaders deriveAccessScheme
  rw [h]

theorem t06_withRequestUri_first_kept_wins (u1 u2 : Nat) :
    effectiveRequestUri (some u1) u2 = u1 := rfl

end TraefikCodeCert.Proofs.HeaderFirewallProofs
