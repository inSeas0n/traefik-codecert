/-
  TraefikCodeCert.Spec.HeaderFirewall — Tier-2 Executable Model (Pillar II: T05–T06)
  Targets in `traefik/traefik v3.8.3`:
    - T05 (CVE-2026-88004 / GHSA-v67p-phpq-fc8x): `pkg/proxy/httputil/proxy.go` (`pr.Out.Trailer[name] = nil`)
    - T06 (GHSA-h7j7-gm2j-mq6j): `pkg/middlewares/ingressnginx/{request_uri,interpolation}.go`,
      `pkg/middlewares/ingressnginx/snippet/{snippet,connectionheader}.go`,
      `pkg/middlewares/customerrors/custom_errors.go`
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound).
-/

namespace TraefikCodeCert.Spec.HeaderFirewall

/-! ### T05: Reverse-Proxy Request Trailer Stripping (`pkg/proxy/httputil/proxy.go`) -/

structure TrailerEntry where
  nameId : Nat
  values : List Nat
  deriving DecidableEq, Repr

/-- Patched `v3.8.3` `rewriteRequestBuilder`: keeps declared trailer names, zeroes all trailer values. -/
def stripOutTrailers (ts : List TrailerEntry) : List TrailerEntry :=
  ts.map (fun e => { nameId := e.nameId, values := [] })

/-- Historical buggy `T05`: forwards client trailer values unmodified to backend. -/
def stripOutTrailers_buggy_T05 (ts : List TrailerEntry) : List TrailerEntry :=
  ts

def allTrailerValuesEmpty : List TrailerEntry → Bool
  | [] => true
  | e :: es =>
    match e.values with
    | [] => allTrailerValuesEmpty es
    | _ :: _ => false

def trailerNames (ts : List TrailerEntry) : List Nat :=
  ts.map (fun e => e.nameId)

/-! ### T06: Ingress-NGINX Auth Identity Header Derivation (`ingressnginx` + `snippet` + `customerrors`) -/

inductive SchemeKind where
  | http
  | https
  | ws
  | wss
  deriving DecidableEq, Repr

/-- Parsed server-side connection/request facts (never taken from untrusted client identity headers). -/
structure ServerReqFacts where
  originalUriId : Nat
  rewrittenUriId : Nat
  methodId : Nat
  hostId : Nat
  connTls : Bool
  remoteIpId : Nat
  trustedXffFirstIp : Option Nat
  trustedXfp : Option SchemeKind
  deriving DecidableEq, Repr

/-- Untrusted client-supplied NGINX identity headers carried on the incoming HTTP request. -/
structure ClientForgedHeaders where
  forgedOrigUri : Option Nat
  forgedOrigUrlHost : Option Nat
  forgedOrigMethod : Option Nat
  forgedRedirect : Option Nat
  forgedRealIp : Option Nat
  forgedScheme : Option SchemeKind
  forgedSentFrom : Option Nat
  deriving DecidableEq, Repr

/-- Outgoing auth request headers synthesized by `snippet.writeHeader`. -/
structure AuthForwardHeaders where
  xOriginalUri : Nat
  xAuthRequestRedirect : Nat
  xOriginalUrlScheme : SchemeKind
  xOriginalUrlHost : Nat
  xOriginalUrlUri : Nat
  xOriginalMethod : Nat
  xRealIp : Nat
  xScheme : SchemeKind
  xSentFrom : Option Nat
  deriving DecidableEq, Repr

def connScheme (connTls : Bool) : SchemeKind :=
  if connTls then .https else .http

/-- Patched `v3.8.3` `realIP`: first valid IP from trusted `X-Forwarded-For`, else connection `remoteIpId`. -/
def deriveRealIp (s : ServerReqFacts) : Nat :=
  match s.trustedXffFirstIp with
  | some ip => ip
  | none => s.remoteIpId

/-- Patched `v3.8.3` `X-Scheme` derivation: trusted `X-Forwarded-Proto` except `ws`/`wss`, else connection scheme. -/
def deriveAccessScheme (s : ServerReqFacts) : SchemeKind :=
  match s.trustedXfp with
  | some .http => .http
  | some .https => .https
  | some .ws => connScheme s.connTls
  | some .wss => connScheme s.connTls
  | none => connScheme s.connTls

/-- Patched `v3.8.3` `WithRequestURI` + `RequestURI`: first kept pre-rewrite URI wins. -/
def effectiveRequestUri (kept : Option Nat) (currentUri : Nat) : Nat :=
  match kept with
  | some u => u
  | none => currentUri

/-- Patched `v3.8.3` `snippet.writeHeader`: derives all identity headers strictly from `ServerReqFacts` and deletes `X-Sent-From`. -/
def buildAuthForwardHeaders (s : ServerReqFacts) (_c : ClientForgedHeaders) : AuthForwardHeaders :=
  let origUri := effectiveRequestUri (some s.originalUriId) s.rewrittenUriId
  let sch := connScheme s.connTls
  { xOriginalUri := origUri
    xAuthRequestRedirect := origUri
    xOriginalUrlScheme := sch
    xOriginalUrlHost := s.hostId
    xOriginalUrlUri := origUri
    xOriginalMethod := s.methodId
    xRealIp := deriveRealIp s
    xScheme := deriveAccessScheme s
    xSentFrom := none }

/-- Historical buggy `T06`: preserves client-forged NGINX identity headers (`CopyHeaders`) and uses post-rewrite URI. -/
def buildAuthForwardHeaders_buggy_T06 (s : ServerReqFacts) (c : ClientForgedHeaders) : AuthForwardHeaders :=
  let sch := connScheme s.connTls
  let uri := match c.forgedOrigUri with | some u => u | none => s.rewrittenUriId
  { xOriginalUri := uri
    xAuthRequestRedirect := match c.forgedRedirect with | some r => r | none => s.rewrittenUriId
    xOriginalUrlScheme := match c.forgedScheme with | some cs => cs | none => sch
    xOriginalUrlHost := match c.forgedOrigUrlHost with | some h => h | none => s.hostId
    xOriginalUrlUri := uri
    xOriginalMethod := match c.forgedOrigMethod with | some m => m | none => s.methodId
    xRealIp := match c.forgedRealIp with | some ip => ip | none => s.remoteIpId
    xScheme := match c.forgedScheme with | some cs => cs | none => sch
    xSentFrom := c.forgedSentFrom }

end TraefikCodeCert.Spec.HeaderFirewall
