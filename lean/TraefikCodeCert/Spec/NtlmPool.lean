/-
  TraefikCodeCert.Spec.NtlmPool — Tier-2 Executable Model (Pillar III: T07–T08)
  Targets in `traefik/traefik v3.8.3`:
    - T07 (GHSA-p956-6gvv-mxqp): `pkg/server/service/kerberos/roundtripper.go` (`Proxy-Authorization` check)
    - T08 (GHSA-53qr-784g-cj35): `pkg/proxy/fast/connpool.go`, `pkg/proxy/fast/proxy.go` (`stickyConnPools` isolation)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound).
-/
import Vendor.ConstellationCoreSingle

namespace TraefikCodeCert.Spec.NtlmPool

/-! ### Shared Connection-Bound Scheme Classifier (`containsNTLMorNegotiate`) -/

inductive AuthScheme where
  | none
  | basic
  | bearer
  | ntlm
  | negotiate
  deriving DecidableEq, Repr

def isConnBoundScheme (s : AuthScheme) : Bool :=
  match s with
  | .ntlm => true
  | .negotiate => true
  | .none => false
  | .basic => false
  | .bearer => false

def hasConnBoundScheme : List AuthScheme → Bool
  | [] => false
  | s :: ss => isConnBoundScheme s || hasConnBoundScheme ss

/-! ### T07: KerberosRoundTripper `Authorization` + `Proxy-Authorization` (`pkg/server/service/kerberos/roundtripper.go`) -/

inductive PoolTarget where
  | sharedOriginal
  | dedicatedSticky
  deriving DecidableEq, Repr

structure KerberosReqCtx where
  hasConnCtx : Bool
  alreadyStuck : Bool
  authHeaders : List AuthScheme
  proxyAuthHeaders : List AuthScheme
  deriving DecidableEq, Repr

/-- Patched `v3.8.3` `kerberos.roundTripper.RoundTrip`: sticks on both `Authorization` and `Proxy-Authorization`. -/
def selectKerberosPool (ctx : KerberosReqCtx) : PoolTarget :=
  if !ctx.hasConnCtx then
    .sharedOriginal
  else if ctx.alreadyStuck then
    .dedicatedSticky
  else if hasConnBoundScheme ctx.authHeaders || hasConnBoundScheme ctx.proxyAuthHeaders then
    .dedicatedSticky
  else
    .sharedOriginal

/-- Historical buggy `T07`: checked only `Authorization`, omitting `Proxy-Authorization`. -/
def selectKerberosPool_buggy_T07 (ctx : KerberosReqCtx) : PoolTarget :=
  if !ctx.hasConnCtx then
    .sharedOriginal
  else if ctx.alreadyStuck then
    .dedicatedSticky
  else if hasConnBoundScheme ctx.authHeaders then
    .dedicatedSticky
  else
    .sharedOriginal

/-! ### T08: FastProxy Sticky Dedicated Connection Pool Isolation (`pkg/proxy/fast/{connpool,proxy}.go`) -/

structure BackendSocket where
  sockId : Nat
  taintedByFrontend : Option Nat
  deriving DecidableEq, Repr

structure FastPoolState where
  sharedIdle : List BackendSocket
  dedicatedIdle : List (Nat × BackendSocket)
  stuckFrontends : List Nat
  nextSockId : Nat
  deriving DecidableEq, Repr

def natMem (x : Nat) : List Nat → Bool
  | [] => false
  | y :: ys => (x == y) || natMem x ys

def initFastPoolState : FastPoolState :=
  { sharedIdle := [], dedicatedIdle := [], stuckFrontends := [], nextSockId := 1 }

/-- Incoming FastProxy request event carrying frontend ID and header auth schemes. -/
structure FastProxyReq where
  frontendId : Nat
  authHeaders : List AuthScheme
  proxyAuthHeaders : List AuthScheme
  deriving DecidableEq, Repr

def reqCarriesConnBoundAuth (r : FastProxyReq) : Bool :=
  hasConnBoundScheme r.authHeaders || hasConnBoundScheme r.proxyAuthHeaders

/-- Patched `v3.8.3` `fast.ReverseProxy.roundTrip`: routes already-stuck or NTLM/Negotiate frontends to dedicated pool. -/
def fastProxyStep (st : FastPoolState) (r : FastProxyReq) : FastPoolState :=
  let alreadyStuck := natMem r.frontendId st.stuckFrontends
  let carriesAuth := reqCarriesConnBoundAuth r
  if alreadyStuck || carriesAuth then
    let sock : BackendSocket := { sockId := st.nextSockId, taintedByFrontend := some r.frontendId }
    let stuck' := if alreadyStuck then st.stuckFrontends else r.frontendId :: st.stuckFrontends
    { sharedIdle := st.sharedIdle
      dedicatedIdle := (r.frontendId, sock) :: st.dedicatedIdle
      stuckFrontends := stuck'
      nextSockId := st.nextSockId + 1 }
  else
    let sock : BackendSocket := { sockId := st.nextSockId, taintedByFrontend := none }
    { sharedIdle := sock :: st.sharedIdle
      dedicatedIdle := st.dedicatedIdle
      stuckFrontends := st.stuckFrontends
      nextSockId := st.nextSockId + 1 }

/-- Historical buggy `T08`: had no `stickyConnPools`; every socket returned to shared `p.connPool`. -/
def fastProxyStep_buggy_T08 (st : FastPoolState) (r : FastProxyReq) : FastPoolState :=
  let taint : Option Nat := if reqCarriesConnBoundAuth r then some r.frontendId else none
  let sock : BackendSocket := { sockId := st.nextSockId, taintedByFrontend := taint }
  { sharedIdle := sock :: st.sharedIdle
    dedicatedIdle := st.dedicatedIdle
    stuckFrontends := st.stuckFrontends
    nextSockId := st.nextSockId + 1 }

def allSocketsUntainted : List BackendSocket → Prop
  | [] => True
  | s :: ss => s.taintedByFrontend = none ∧ allSocketsUntainted ss

def allSocketsUntaintedBool : List BackendSocket → Bool
  | [] => true
  | s :: ss =>
    match s.taintedByFrontend with
    | none => allSocketsUntaintedBool ss
    | some _ => false

/-- Transition system for all reachable `fast.ReverseProxy` request traces. -/
def fastPoolTransSys : ConstellationCore.Protocol.TransSys FastPoolState :=
  { init := fun st => st = initFastPoolState
    step := fun st st' => ∃ r : FastProxyReq, st' = fastProxyStep st r }

end TraefikCodeCert.Spec.NtlmPool
