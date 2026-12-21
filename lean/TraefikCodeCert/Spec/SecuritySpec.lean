/-
  TraefikCodeCert.Spec.SecuritySpec — Tier-1 Security Specification (T01–T12)
  Human-audited trust boundary (strictly <= 5.0% of project-owned 4-strata LOC, excluding lean/Vendor/).
  Every predicate binds directly to executable Tier-2 models across all 4 cloud-native proxy pillars.
-/
import Vendor.ConstellationCoreSingle
import TraefikCodeCert.Spec.TlsIsolation
import TraefikCodeCert.Spec.HeaderFirewall
import TraefikCodeCert.Spec.NtlmPool
import TraefikCodeCert.Spec.BoundsSandbox

namespace TraefikCodeCert.Spec.SecuritySpec

open TraefikCodeCert.Spec.TlsIsolation
open TraefikCodeCert.Spec.HeaderFirewall
open TraefikCodeCert.Spec.NtlmPool
open TraefikCodeCert.Spec.BoundsSandbox

/-- T01 (GHSA-m3gr-xf9r-m4pm): Any unreadable CA forces fail-closed consumer verdict, never silent open mTLS. -/
def SpecT01_FileCaFailClosed (mode : ClientAuthMode) (cas : List CaEntry) : Prop :=
  hasUnreadableEntry cas = true →
  evalTlsCaConsumer mode (loadCaFiles cas) = .failClosedUnreadable

/-- T02 (GHSA-h422-c34x-hh7w): `applyModel` `DeepCopy` isolates router-1 TLS options across all router-2 writes. -/
def SpecT02_EntrypointTlsIsolation (initOpt : Nat) : Prop :=
  ∀ h, ConstellationCore.Protocol.Reachable (epTlsTransSys initOpt) h →
  h.r1Opt = initOpt ∧ h.aliased = false

/-- T03 (GHSA-9657-c2gv-wjpj): Host TLS-option conflict detection canonicalizes trailing FQDN dots. -/
def SpecT03_TrailingDotConflict (r1 r2 : RouterTlsBinding) : Prop :=
  r1.host.labels = r2.host.labels → r1.tlsOption ≠ r2.tlsOption →
  detectTlsConflict r1 r2 = true

/-- T04 (GHSA-7vpc-68c2-vjw4): Non-HTTPS TCP TLS termination bounds handshake duration by `entryPoint.ReadTimeout`. -/
def SpecT04_TcpTlsHandshakeBounded (ctx : TcpTlsCtx) : Prop :=
  ctx.isHttpsForwarder = false → 0 < ctx.epReadTimeoutMs →
  evalTcpTlsHandshake ctx ≠ .unboundedHang ∧
  (ctx.epReadTimeoutMs < ctx.clientHandshakeMs → evalTcpTlsHandshake ctx = .timedOut)

/-- T05 (CVE-2026-88004): Reverse proxy strips all untrusted client request trailer values while preserving names. -/
def SpecT05_RequestTrailersStripped (ts : List TrailerEntry) : Prop :=
  allTrailerValuesEmpty (stripOutTrailers ts) = true ∧
  trailerNames (stripOutTrailers ts) = trailerNames ts

/-- T06 (GHSA-h7j7-gm2j-mq6j): Ingress-NGINX auth identity headers are invariant to client forgery and keep original URI. -/
def SpecT06_IngressAuthIdentityDerived (s : ServerReqFacts) (c1 c2 : ClientForgedHeaders) : Prop :=
  buildAuthForwardHeaders s c1 = buildAuthForwardHeaders s c2 ∧
  (buildAuthForwardHeaders s c1).xOriginalUri = s.originalUriId ∧
  (buildAuthForwardHeaders s c1).xSentFrom = none

/-- T07 (GHSA-p956-6gvv-mxqp): Both `Authorization` and `Proxy-Authorization` NTLM/Negotiate bypass shared pool. -/
def SpecT07_ProxyAuthConnectionBound (ctx : KerberosReqCtx) : Prop :=
  ctx.hasConnCtx = true →
  (hasConnBoundScheme ctx.authHeaders = true ∨ hasConnBoundScheme ctx.proxyAuthHeaders = true) →
  selectKerberosPool ctx = .dedicatedSticky

/-- T08 (GHSA-53qr-784g-cj35): FastProxy never returns an NTLM/Negotiate-tainted socket to the shared idle pool. -/
def SpecT08_FastProxyPoolIsolation : Prop :=
  ∀ st, ConstellationCore.Protocol.Reachable fastPoolTransSys st →
  allSocketsUntainted st.sharedIdle

/-- T09 (GHSA-jh7r-pf92-7jp8): `Accept-Encoding` parser bounds output entries by `supported.length` with valid `qvalue`. -/
def SpecT09_AcceptEncodingBounded (items : List AcceptItem) (supported : List Nat) : Prop :=
  (parseAcceptableEncodings items supported).length ≤ supported.length ∧
  ∀ e, e ∈ parseAcceptableEncodings items supported → 0 < e.milliWeight ∧ e.milliWeight ≤ 1000

/-- T10 (GHSA-3rh5-223h-cpwr + GHSA-x5pf-cqh3-2gv8): Compress Brotli and Zstd encoders enforce strict memory caps. -/
def SpecT10_CompressMemoryCapped (k : Nat) : Prop :=
  brotliWithinCap traefikBrotliOpts = true ∧ zstdWithinCap traefikZstdOpts = true ∧
  k * brotliWriterMemKiB traefikBrotliOpts ≤ k * 4096 ∧
  k * zstdWriterMemKiB traefikZstdOpts ≤ k * 1024

/-- T11 (GHSA-mr26-95m4-7g93): WASM `os.Root` confinement prevents host escape and forbids guest symlink creation. -/
def SpecT11_WasmRootConfinement (dirStack : List Nat) (p : GuestPath) (symlinks : List GuestPath) : Prop :=
  wasmOpenConfined dirStack p symlinks ≠ .escapedHost ∧
  (p.isAbs = true → wasmOpenConfined dirStack p symlinks = .errPerm) ∧
  wasmSymlinkCreate p = .errPerm

/-- T12 (GHSA-wggr-xpvg-397w): Explicit empty `crossProviderNamespaces: []` denies every namespace across providers. -/
def SpecT12_K8sEmptyCrossProviderDenyAll (nsId : Nat) : Prop :=
  isCrossProviderNsAllowed .explicitEmpty nsId = false

end TraefikCodeCert.Spec.SecuritySpec
