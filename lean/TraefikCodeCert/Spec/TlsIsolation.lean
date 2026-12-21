/-
  TraefikCodeCert.Spec.TlsIsolation — Tier-2 Executable Model (Pillar I: T01–T04)
  Targets in `traefik/traefik v3.8.3`:
    - T01 (GHSA-m3gr-xf9r-m4pm): `pkg/provider/file/file.go` (`readCA` fail-closed retention)
    - T02 (GHSA-h422-c34x-hh7w): `pkg/server/aggregator.go` (`applyModel` `m.TLS.DeepCopy()`)
    - T03 (GHSA-9657-c2gv-wjpj): `pkg/server/aggregator.go` (`findConflictingRouters` trailing-dot trim)
    - T04 (GHSA-7vpc-68c2-vjw4): `pkg/tcp/tls.go`, `pkg/server/router/tcp/manager.go`, `pkg/server/routerfactory.go`
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound).
-/
import Vendor.ConstellationCoreSingle

namespace TraefikCodeCert.Spec.TlsIsolation

/-! ### T01: File Provider Unreadable CA Fail-Closed Model (`pkg/provider/file/file.go`) -/

inductive CaSourceState where
  | readablePem
  | unreadablePath
  deriving DecidableEq, Repr

structure CaEntry where
  id : Nat
  state : CaSourceState
  deriving DecidableEq, Repr

inductive LoadedCa where
  | pemContent (id : Nat)
  | retainedUnreadable (id : Nat)
  deriving DecidableEq, Repr

inductive ClientAuthMode where
  | defaultOmitted
  | noClientCert
  | requireAndVerifyClientCert
  deriving DecidableEq, Repr

inductive CaEvalVerdict where
  | failClosedUnreadable
  | failClosedEmptyCa
  | mtlsEnforced
  | openNoClientAuth
  deriving DecidableEq, Repr

/-- Patched `v3.8.3` `readCA`: on read error returns the original CA entry so downstream fails closed. -/
def readCaPatched (c : CaEntry) : LoadedCa :=
  match c.state with
  | .readablePem => .pemContent c.id
  | .unreadablePath => .retainedUnreadable c.id

/-- Patched `v3.8.3` `loadFileConfig` CA loader (`ClientAuth.CAFiles` & `ServersTransport.RootCAs`). -/
def loadCaFiles (cas : List CaEntry) : List LoadedCa :=
  cas.map readCaPatched

/-- Historical buggy `T01` loader (`if err != nil { log; continue }`): silently drops unreadable CAs. -/
def loadCaFiles_buggy_T01 : List CaEntry → List LoadedCa
  | [] => []
  | c :: cs =>
    match c.state with
    | .readablePem => .pemContent c.id :: loadCaFiles_buggy_T01 cs
    | .unreadablePath => loadCaFiles_buggy_T01 cs

def hasUnreadableEntry : List CaEntry → Bool
  | [] => false
  | c :: cs =>
    match c.state with
    | .unreadablePath => true
    | .readablePem => hasUnreadableEntry cs

def hasRetainedUnreadable : List LoadedCa → Bool
  | [] => false
  | x :: xs =>
    match x with
    | .retainedUnreadable _ => true
    | .pemContent _ => hasRetainedUnreadable xs

/-- Downstream TLS option consumer matching `pkg/tls/tlsmanager.go:474-514`. -/
def evalTlsCaConsumer (mode : ClientAuthMode) (loaded : List LoadedCa) : CaEvalVerdict :=
  if hasRetainedUnreadable loaded then
    .failClosedUnreadable
  else
    match mode, loaded with
    | .requireAndVerifyClientCert, _ :: _ => .mtlsEnforced
    | .requireAndVerifyClientCert, [] => .failClosedEmptyCa
    | .defaultOmitted, _ :: _ => .mtlsEnforced
    | .defaultOmitted, [] => .openNoClientAuth
    | .noClientCert, _ => .openNoClientAuth

/-! ### T02: EntryPoint Model TLS DeepCopy Isolation (`pkg/server/aggregator.go`) -/

/-- Two-router heap state modeling `applyModel` on a shared entryPoint model `m.TLS`. -/
structure EpTlsHeap where
  modelOpt : Nat
  r1Opt : Nat
  r2Opt : Nat
  aliased : Bool
  deriving DecidableEq, Repr

/-- Patched `v3.8.3` `applyModel`: `cp.TLS = m.TLS.DeepCopy()` allocates independent copies (`aliased = false`). -/
def initEpTlsHeap (modelOpt : Nat) : EpTlsHeap :=
  { modelOpt := modelOpt, r1Opt := modelOpt, r2Opt := modelOpt, aliased := false }

/-- Historical buggy `T02` `applyModel`: `cp.TLS = m.TLS` aliases both routers to one pointer (`aliased = true`). -/
def initEpTlsHeap_buggy_T02 (modelOpt : Nat) : EpTlsHeap :=
  { modelOpt := modelOpt, r1Opt := modelOpt, r2Opt := modelOpt, aliased := true }

/-- Resolution step writing `newOpt` into router 2's `TLS.ResolvedOptions`. -/
def resolveRouter2TlsStep (h : EpTlsHeap) (newOpt : Nat) : EpTlsHeap :=
  if h.aliased then
    { h with modelOpt := newOpt, r1Opt := newOpt, r2Opt := newOpt }
  else
    { h with r2Opt := newOpt }

/-- Transition system for all reachable entryPoint TLS resolution sequences starting from `initEpTlsHeap`. -/
def epTlsTransSys (initOpt : Nat) : ConstellationCore.Protocol.TransSys EpTlsHeap :=
  { init := fun h => h = initEpTlsHeap initOpt
    step := fun h h' => ∃ newOpt : Nat, h' = resolveRouter2TlsStep h newOpt }

/-! ### T03: Trailing-Dot FQDN TLS-Option Conflict Detection (`pkg/server/aggregator.go`) -/

structure FqdnHost where
  labels : List Nat
  trailingDot : Bool
  deriving DecidableEq, Repr

structure RouterTlsBinding where
  routerId : Nat
  host : FqdnHost
  tlsOption : Nat
  deriving DecidableEq, Repr

def natListEq : List Nat → List Nat → Bool
  | [], [] => true
  | a :: as, b :: bs => (a == b) && natListEq as bs
  | [], _ :: _ => false
  | _ :: _, [] => false

/-- Patched `v3.8.3` `strings.TrimSuffix(domain, ".")`. -/
def canonicalizeHost (h : FqdnHost) : FqdnHost :=
  { h with trailingDot := false }

def hostExactEq (a b : FqdnHost) : Bool :=
  natListEq a.labels b.labels && (a.trailingDot == b.trailingDot)

/-- Patched `v3.8.3` `findConflictingRouters` pairwise conflict check after trailing-dot canonicalization. -/
def detectTlsConflict (r1 r2 : RouterTlsBinding) : Bool :=
  hostExactEq (canonicalizeHost r1.host) (canonicalizeHost r2.host) &&
    !(r1.tlsOption == r2.tlsOption)

/-- Historical buggy `T03`: compares raw uncanonicalized domains (trailing dot creates distinct map key). -/
def detectTlsConflict_buggy_T03 (r1 r2 : RouterTlsBinding) : Bool :=
  hostExactEq r1.host r2.host &&
    !(r1.tlsOption == r2.tlsOption)

/-! ### T04: TCP Router TLS Handshake Timeout Enforcement (`pkg/tcp/tls.go`, `router/tcp/manager.go`) -/

structure TcpTlsCtx where
  epReadTimeoutMs : Nat
  isHttpsForwarder : Bool
  clientHandshakeMs : Nat
  deriving DecidableEq, Repr

inductive HandshakeOutcome where
  | completed
  | timedOut
  | unboundedHang
  deriving DecidableEq, Repr

/-- Patched `v3.8.3`: TCP routers bind `HandshakeTimeout := m.readTimeouts[entryPointName]`. -/
def effectiveHandshakeTimeout (ctx : TcpTlsCtx) : Nat :=
  if ctx.isHttpsForwarder then 0 else ctx.epReadTimeoutMs

/-- Historical buggy `T04`: `TLSHandler` had no `HandshakeTimeout` field (`0` = unbounded). -/
def effectiveHandshakeTimeout_buggy_T04 (_ctx : TcpTlsCtx) : Nat := 0

def evalHandshakeWithTimeout (timeoutMs clientMs : Nat) : HandshakeOutcome :=
  if timeoutMs == 0 then
    if clientMs == 0 then .completed else .unboundedHang
  else if clientMs ≤ timeoutMs then
    .completed
  else
    .timedOut

/-- Patched `v3.8.3` TCP TLS handshake outcome (`TLSHandler.ServeTCP` + `handshakeConn.handshake`). -/
def evalTcpTlsHandshake (ctx : TcpTlsCtx) : HandshakeOutcome :=
  evalHandshakeWithTimeout (effectiveHandshakeTimeout ctx) ctx.clientHandshakeMs

/-- Historical buggy `T04` TCP TLS handshake outcome. -/
def evalTcpTlsHandshake_buggy_T04 (ctx : TcpTlsCtx) : HandshakeOutcome :=
  evalHandshakeWithTimeout (effectiveHandshakeTimeout_buggy_T04 ctx) ctx.clientHandshakeMs

end TraefikCodeCert.Spec.TlsIsolation
