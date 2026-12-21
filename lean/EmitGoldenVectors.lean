/-
  EmitGoldenVectors.lean — Deterministic Pure-Init Lean 4.37.0 Golden Vector Emitter
  Evaluates the verified Tier-2 executable models across 144 accept + reject test cases
  (12 vectors per advisory T01–T12) and writes `../artifacts/golden_vectors.json`.
-/
import TraefikCodeCert

open TraefikCodeCert.Spec.TlsIsolation
open TraefikCodeCert.Spec.HeaderFirewall
open TraefikCodeCert.Spec.NtlmPool
open TraefikCodeCert.Spec.BoundsSandbox

private def escStr (s : String) : String := s

private def jStr (s : String) : String := "\"" ++ escStr s ++ "\""
private def jBool (b : Bool) : String := if b then "true" else "false"
private def jNat (n : Nat) : String := toString n

private def jList (xs : List String) : String :=
  "[" ++ String.intercalate ", " xs ++ "]"

private def jObj (kvs : List (String × String)) : String :=
  "{" ++ String.intercalate ", " (kvs.map (fun (k, v) => jStr k ++ ": " ++ v)) ++ "}"

private def caVerdictStr : CaEvalVerdict → String
  | .failClosedUnreadable => "fail_closed_unreadable"
  | .failClosedEmptyCa => "fail_closed_empty_ca"
  | .mtlsEnforced => "mtls_enforced"
  | .openNoClientAuth => "open_no_client_auth"

private def clientAuthModeStr : ClientAuthMode → String
  | .defaultOmitted => "default_omitted"
  | .noClientCert => "no_client_cert"
  | .requireAndVerifyClientCert => "require_and_verify"

private def hsOutcomeStr : HandshakeOutcome → String
  | .completed => "completed"
  | .timedOut => "timed_out"
  | .unboundedHang => "unbounded_hang"

private def schemeStr : SchemeKind → String
  | .http => "http"
  | .https => "https"
  | .ws => "ws"
  | .wss => "wss"

private def authSchemeStr : AuthScheme → String
  | .none => "none"
  | .basic => "Basic"
  | .bearer => "Bearer"
  | .ntlm => "NTLM"
  | .negotiate => "Negotiate"

private def poolTargetStr : PoolTarget → String
  | .sharedOriginal => "shared_original"
  | .dedicatedSticky => "dedicated_sticky"

private def wasmOutcomeStr : WasmFsOutcome → String
  | .okConfined _ => "ok_confined"
  | .errPerm => "err_perm"
  | .errLoop => "err_loop"
  | .escapedHost => "escaped_host"

private def mkVec (vid adv kind : String) (params expected : List (String × String)) : String :=
  jObj [
    ("vector_id", jStr vid),
    ("advisory", jStr adv),
    ("kind", jStr kind),
    ("params", jObj params),
    ("expected", jObj expected)
  ]

-- T01: 12 vectors (6 reject/fail-closed + 6 accept)
private def t01Vectors : List String :=
  let cases : List (String × String × ClientAuthMode × List CaEntry) := [
    ("T01_V01", "reject", .defaultOmitted, [{ id := 1, state := .unreadablePath }]),
    ("T01_V02", "reject", .requireAndVerifyClientCert, [{ id := 1, state := .readablePem }, { id := 2, state := .unreadablePath }]),
    ("T01_V03", "reject", .defaultOmitted, [{ id := 1, state := .unreadablePath }, { id := 2, state := .readablePem }]),
    ("T01_V04", "reject", .requireAndVerifyClientCert, [{ id := 1, state := .unreadablePath }, { id := 2, state := .unreadablePath }]),
    ("T01_V05", "reject", .noClientCert, [{ id := 1, state := .unreadablePath }]),
    ("T01_V06", "reject", .requireAndVerifyClientCert, [{ id := 1, state := .readablePem }, { id := 2, state := .readablePem }, { id := 3, state := .unreadablePath }]),
    ("T01_V07", "accept", .requireAndVerifyClientCert, [{ id := 1, state := .readablePem }]),
    ("T01_V08", "accept", .defaultOmitted, [{ id := 1, state := .readablePem }, { id := 2, state := .readablePem }]),
    ("T01_V09", "accept", .requireAndVerifyClientCert, [{ id := 1, state := .readablePem }, { id := 2, state := .readablePem }, { id := 3, state := .readablePem }]),
    ("T01_V10", "accept", .noClientCert, []),
    ("T01_V11", "accept", .noClientCert, [{ id := 1, state := .readablePem }]),
    ("T01_V12", "accept", .defaultOmitted, [])
  ]
  cases.map fun (vid, kind, mode, cas) =>
    let loaded := loadCaFiles cas
    let verdict := evalTlsCaConsumer mode loaded
    let caFlags := cas.map (fun c => jBool (c.state == .readablePem))
    mkVec vid "T01" kind
      [("client_auth_mode", jStr (clientAuthModeStr mode)),
       ("require_mtls", jBool (mode == .requireAndVerifyClientCert)),
       ("ca_readable_flags", jList caFlags)]
      [("retained_count", jNat loaded.length),
       ("has_unreadable", jBool (hasRetainedUnreadable loaded)),
       ("verdict", jStr (caVerdictStr verdict)),
       ("safe_accept", jBool (verdict == .mtlsEnforced || verdict == .openNoClientAuth))]

-- T02: 12 vectors (6 mutated-r2 isolation checks + 6 same-option/zero checks)
private def t02Vectors : List String :=
  let cases : List (String × String × Nat × Nat) := [
    ("T02_V01", "reject", 1, 2),
    ("T02_V02", "reject", 1, 3),
    ("T02_V03", "reject", 2, 1),
    ("T02_V04", "reject", 2, 4),
    ("T02_V05", "reject", 3, 5),
    ("T02_V06", "reject", 10, 20),
    ("T02_V07", "accept", 1, 1),
    ("T02_V08", "accept", 2, 2),
    ("T02_V09", "accept", 3, 3),
    ("T02_V10", "accept", 4, 4),
    ("T02_V11", "accept", 5, 5),
    ("T02_V12", "accept", 0, 0)
  ]
  cases.map fun (vid, kind, initOpt, mutOpt) =>
    let st := resolveRouter2TlsStep (initEpTlsHeap initOpt) mutOpt
    mkVec vid "T02" kind
      [("init_opt", jNat initOpt), ("mut_opt", jNat mutOpt)]
      [("r1_opt", jNat st.r1Opt), ("r2_opt", jNat st.r2Opt),
       ("r1_preserved", jBool (st.r1Opt == initOpt))]

-- T03: 12 vectors (6 conflicting incl. trailing-dot + 6 non-conflicting)
private def t03Vectors : List String :=
  let cases : List (String × String × String × String × Nat × Nat × RouterTlsBinding × RouterTlsBinding) := [
    ("T03_V01", "reject", "example.com", "example.com.", 1, 2,
      ⟨1, ⟨[1, 2], false⟩, 1⟩, ⟨2, ⟨[1, 2], true⟩, 2⟩),
    ("T03_V02", "reject", "example.com.", "example.com", 2, 1,
      ⟨1, ⟨[1, 2], true⟩, 2⟩, ⟨2, ⟨[1, 2], false⟩, 1⟩),
    ("T03_V03", "reject", "api.example.com", "api.example.com.", 1, 3,
      ⟨1, ⟨[3, 1, 2], false⟩, 1⟩, ⟨2, ⟨[3, 1, 2], true⟩, 3⟩),
    ("T03_V04", "reject", "auth.internal.local.", "auth.internal.local", 2, 3,
      ⟨1, ⟨[4, 5, 6], true⟩, 2⟩, ⟨2, ⟨[4, 5, 6], false⟩, 3⟩),
    ("T03_V05", "reject", "example.com", "example.com", 1, 2,
      ⟨1, ⟨[1, 2], false⟩, 1⟩, ⟨2, ⟨[1, 2], false⟩, 2⟩),
    ("T03_V06", "reject", "example.com.", "example.com.", 1, 2,
      ⟨1, ⟨[1, 2], true⟩, 1⟩, ⟨2, ⟨[1, 2], true⟩, 2⟩),
    ("T03_V07", "accept", "example.com", "example.com.", 1, 1,
      ⟨1, ⟨[1, 2], false⟩, 1⟩, ⟨2, ⟨[1, 2], true⟩, 1⟩),
    ("T03_V08", "accept", "example.com", "other.com", 1, 2,
      ⟨1, ⟨[1, 2], false⟩, 1⟩, ⟨2, ⟨[9, 2], false⟩, 2⟩),
    ("T03_V09", "accept", "example.com.", "other.com.", 1, 2,
      ⟨1, ⟨[1, 2], true⟩, 1⟩, ⟨2, ⟨[9, 2], true⟩, 2⟩),
    ("T03_V10", "accept", "a.example.com", "b.example.com.", 1, 2,
      ⟨1, ⟨[10, 1, 2], false⟩, 1⟩, ⟨2, ⟨[11, 1, 2], true⟩, 2⟩),
    ("T03_V11", "accept", "api.example.com.", "api.example.com", 2, 2,
      ⟨1, ⟨[3, 1, 2], true⟩, 2⟩, ⟨2, ⟨[3, 1, 2], false⟩, 2⟩),
    ("T03_V12", "accept", "svc.local", "svc.local", 0, 0,
      ⟨1, ⟨[7, 6], false⟩, 0⟩, ⟨2, ⟨[7, 6], false⟩, 0⟩)
  ]
  cases.map fun (vid, kind, h1, h2, o1, o2, r1, r2) =>
    let conflict := detectTlsConflict r1 r2
    mkVec vid "T03" kind
      [("host1", jStr h1), ("host2", jStr h2), ("opt1", jNat o1), ("opt2", jNat o2)]
      [("conflict", jBool conflict)]

-- T04: 12 vectors (6 timeout rejects + 6 bounded completes)
private def t04Vectors : List String :=
  let cases : List (String × String × TcpTlsCtx) := [
    ("T04_V01", "reject", ⟨50, false, 250⟩),
    ("T04_V02", "reject", ⟨80, false, 400⟩),
    ("T04_V03", "reject", ⟨100, false, 500⟩),
    ("T04_V04", "reject", ⟨120, false, 600⟩),
    ("T04_V05", "reject", ⟨60, false, 300⟩),
    ("T04_V06", "reject", ⟨40, false, 200⟩),
    ("T04_V07", "accept", ⟨200, false, 10⟩),
    ("T04_V08", "accept", ⟨250, false, 20⟩),
    ("T04_V09", "accept", ⟨300, false, 30⟩),
    ("T04_V10", "accept", ⟨500, false, 50⟩),
    ("T04_V11", "accept", ⟨150, false, 0⟩),
    ("T04_V12", "accept", ⟨100, true, 0⟩)
  ]
  cases.map fun (vid, kind, ctx) =>
    let out := evalTcpTlsHandshake ctx
    mkVec vid "T04" kind
      [("ep_read_timeout_ms", jNat ctx.epReadTimeoutMs),
       ("is_https_forwarder", jBool ctx.isHttpsForwarder),
       ("client_handshake_ms", jNat ctx.clientHandshakeMs)]
      [("effective_timeout_ms", jNat (effectiveHandshakeTimeout ctx)),
       ("outcome", jStr (hsOutcomeStr out)),
       ("timed_out", jBool (out == .timedOut))]

-- T05: 12 vectors (6 with smuggled trailer values + 6 empty/no-trailer requests)
private def t05Vectors : List String :=
  let cases : List (String × String × List TrailerEntry × List String × List String) := [
    ("T05_V01", "reject", [⟨1, [10]⟩], ["X-Forwarded-User"], ["admin"]),
    ("T05_V02", "reject", [⟨2, [20]⟩], ["X-Auth-Role"], ["superuser"]),
    ("T05_V03", "reject", [⟨1, [10]⟩, ⟨2, [20]⟩], ["X-Forwarded-User", "X-Custom-Trailer"], ["root", "evil"]),
    ("T05_V04", "reject", [⟨3, [30, 31]⟩], ["X-Forwarded-For"], ["127.0.0.1"]),
    ("T05_V05", "reject", [⟨4, [40]⟩], ["X-Tenant-Id"], ["tenant-0"]),
    ("T05_V06", "reject", [⟨5, [50]⟩, ⟨6, [60]⟩], ["X-Debug", "X-Bypass"], ["1", "true"]),
    ("T05_V07", "accept", [], [], []),
    ("T05_V08", "accept", [⟨1, []⟩], ["X-Empty-Trailer"], [""]),
    ("T05_V09", "accept", [], [], []),
    ("T05_V10", "accept", [⟨7, []⟩], ["X-Checksum"], [""]),
    ("T05_V11", "accept", [⟨8, []⟩, ⟨9, []⟩], ["X-Trace", "X-Span"], ["", ""]),
    ("T05_V12", "accept", [], [], [])
  ]
  cases.map fun (vid, kind, ts, names, vals) =>
    let stripped := stripOutTrailers ts
    mkVec vid "T05" kind
      [("trailer_names", jList (names.map jStr)),
       ("trailer_values", jList (vals.map jStr))]
      [("all_values_stripped", jBool (allTrailerValuesEmpty stripped)),
       ("declared_name_count", jNat (trailerNames stripped).length)]

-- T06: 12 vectors (6 forged client identity headers + 6 clean/trusted-proxy cases)
private def t06Vectors : List String :=
  let cases : List (String × String × ServerReqFacts × ClientForgedHeaders × String × String × String × String × String) := [
    ("T06_V01", "reject", ⟨100, 200, 1, 10, false, 50, none, none⟩,
      ⟨some 999, some 888, some 7, some 777, some 666, some .https, some 555⟩,
      "/orig/secret", "/rewritten", "198.51.100.10", "", ""),
    ("T06_V02", "reject", ⟨101, 201, 2, 10, true, 51, none, none⟩,
      ⟨some 998, none, some 8, some 776, some 665, some .http, some 554⟩,
      "/admin/panel", "/v1/panel", "198.51.100.11", "", ""),
    ("T06_V03", "reject", ⟨102, 102, 1, 10, false, 52, none, some .ws⟩,
      ⟨some 997, some 887, none, some 775, some 664, some .https, some 553⟩,
      "/ws/feed", "/ws/feed", "198.51.100.12", "", "ws"),
    ("T06_V04", "reject", ⟨103, 103, 1, 10, true, 53, none, some .wss⟩,
      ⟨some 996, some 886, some 9, none, some 663, some .http, some 552⟩,
      "/wss/stream", "/wss/stream", "198.51.100.13", "", "wss"),
    ("T06_V05", "reject", ⟨104, 204, 1, 10, false, 54, some 60, some .https⟩,
      ⟨some 995, some 885, some 6, some 774, some 662, some .http, some 551⟩,
      "/api/orders?a=1", "/orders?a=1", "198.51.100.14", "203.0.113.5", "https"),
    ("T06_V06", "reject", ⟨105, 205, 3, 10, false, 55, none, none⟩,
      ⟨some 994, some 884, some 5, some 773, some 661, some .https, some 550⟩,
      "/private/data", "/public", "198.51.100.15", "not-an-ip", ""),
    ("T06_V07", "accept", ⟨106, 106, 1, 10, false, 56, none, none⟩,
      ⟨none, none, none, none, none, none, none⟩,
      "/health", "/health", "198.51.100.16", "", ""),
    ("T06_V08", "accept", ⟨107, 107, 1, 10, true, 57, none, none⟩,
      ⟨none, none, none, none, none, none, none⟩,
      "/status", "/status", "198.51.100.17", "", ""),
    ("T06_V09", "accept", ⟨108, 108, 2, 10, false, 58, some 61, some .https⟩,
      ⟨none, none, none, none, none, none, none⟩,
      "/login", "/login", "198.51.100.18", "203.0.113.8, 10.0.0.1", "https"),
    ("T06_V10", "accept", ⟨109, 209, 1, 10, false, 59, none, some .http⟩,
      ⟨none, none, none, none, none, none, none⟩,
      "/app/home", "/home", "198.51.100.19", "", "http"),
    ("T06_V11", "accept", ⟨110, 110, 1, 10, true, 60, some 62, some .https⟩,
      ⟨none, none, none, none, none, none, none⟩,
      "/profile", "/profile", "198.51.100.20", "203.0.113.9", "https"),
    ("T06_V12", "accept", ⟨111, 211, 2, 10, true, 61, none, none⟩,
      ⟨none, none, none, none, none, none, none⟩,
      "/v2/items", "/items", "198.51.100.21", "", "")
  ]
  cases.map fun (vid, kind, s, c, origUri, rewUri, remIp, xff, xfp) =>
    let out := buildAuthForwardHeaders s c
    mkVec vid "T06" kind
      [("orig_uri", jStr origUri),
       ("rewritten_uri", jStr rewUri),
       ("conn_tls", jBool s.connTls),
       ("remote_ip", jStr remIp),
       ("trusted_xff", jStr xff),
       ("trusted_xfp", jStr xfp),
       ("has_forged_headers", jBool (c.forgedOrigUri.isSome || c.forgedRealIp.isSome || c.forgedSentFrom.isSome))]
      [("x_original_uri", jStr origUri),
       ("x_scheme", jStr (schemeStr out.xScheme)),
       ("x_sent_from_deleted", jBool out.xSentFrom.isNone),
       ("uses_trusted_xff", jBool s.trustedXffFirstIp.isSome)]

-- T07: 12 vectors (6 dedicated sticky incl. Proxy-Authorization + 6 shared original)
private def t07Vectors : List String :=
  let cases : List (String × String × KerberosReqCtx) := [
    ("T07_V01", "reject", ⟨true, false, [], [.ntlm]⟩),
    ("T07_V02", "reject", ⟨true, false, [], [.negotiate]⟩),
    ("T07_V03", "reject", ⟨true, false, [.basic], [.ntlm]⟩),
    ("T07_V04", "reject", ⟨true, false, [.ntlm], []⟩),
    ("T07_V05", "reject", ⟨true, false, [.negotiate], []⟩),
    ("T07_V06", "reject", ⟨true, true, [], []⟩),
    ("T07_V07", "accept", ⟨true, false, [], []⟩),
    ("T07_V08", "accept", ⟨true, false, [.basic], []⟩),
    ("T07_V09", "accept", ⟨true, false, [.bearer], []⟩),
    ("T07_V10", "accept", ⟨true, false, [], [.basic]⟩),
    ("T07_V11", "accept", ⟨true, false, [], [.bearer]⟩),
    ("T07_V12", "accept", ⟨false, false, [], [.ntlm]⟩)
  ]
  cases.map fun (vid, kind, ctx) =>
    let tgt := selectKerberosPool ctx
    mkVec vid "T07" kind
      [("has_conn_ctx", jBool ctx.hasConnCtx),
       ("already_stuck", jBool ctx.alreadyStuck),
       ("auth_schemes", jList (ctx.authHeaders.map (fun a => jStr (authSchemeStr a)))),
       ("proxy_auth_schemes", jList (ctx.proxyAuthHeaders.map (fun a => jStr (authSchemeStr a))))]
      [("pool_target", jStr (poolTargetStr tgt)),
       ("uses_dedicated", jBool (tgt == .dedicatedSticky))]

-- T08: 12 vectors (6 NTLM/Negotiate isolated from shared pool + 6 non-NTLM shared)
private def t08Vectors : List String :=
  let cases : List (String × String × FastProxyReq) := [
    ("T08_V01", "reject", ⟨1, [.ntlm], []⟩),
    ("T08_V02", "reject", ⟨2, [.negotiate], []⟩),
    ("T08_V03", "reject", ⟨3, [], [.ntlm]⟩),
    ("T08_V04", "reject", ⟨4, [], [.negotiate]⟩),
    ("T08_V05", "reject", ⟨5, [.basic, .ntlm], []⟩),
    ("T08_V06", "reject", ⟨6, [], [.bearer, .negotiate]⟩),
    ("T08_V07", "accept", ⟨7, [], []⟩),
    ("T08_V08", "accept", ⟨8, [.basic], []⟩),
    ("T08_V09", "accept", ⟨9, [.bearer], []⟩),
    ("T08_V10", "accept", ⟨10, [], [.basic]⟩),
    ("T08_V11", "accept", ⟨11, [], [.bearer]⟩),
    ("T08_V12", "accept", ⟨12, [.none], [.none]⟩)
  ]
  cases.map fun (vid, kind, req) =>
    let st := fastProxyStep initFastPoolState req
    let stuck := natMem req.frontendId st.stuckFrontends
    mkVec vid "T08" kind
      [("frontend_id", jNat req.frontendId),
       ("auth_schemes", jList (req.authHeaders.map (fun a => jStr (authSchemeStr a)))),
       ("proxy_auth_schemes", jList (req.proxyAuthHeaders.map (fun a => jStr (authSchemeStr a))))]
      [("stuck_to_dedicated", jBool stuck),
       ("shared_idle_count", jNat st.sharedIdle.length),
       ("shared_pool_untainted", jBool (allSocketsUntaintedBool st.sharedIdle))]

-- T09: 12 vectors (6 repeated/invalid-qvalue stress + 6 normal RFC 9110 Accept-Encoding)
private def t09Vectors : List String :=
  let sup : List Nat := [1, 2, 3, 4] -- 1=br, 2=gzip, 3=zstd, 4=*
  let cases : List (String × String × String × List AcceptItem) := [
    ("T09_V01", "reject", "gzip, gzip, gzip, gzip, gzip, gzip",
      [⟨2, .omitted⟩, ⟨2, .omitted⟩, ⟨2, .omitted⟩, ⟨2, .omitted⟩, ⟨2, .omitted⟩, ⟨2, .omitted⟩]),
    ("T09_V02", "reject", "gzip;q=.5", [⟨2, .invalid⟩]),
    ("T09_V03", "reject", "gzip;q=0.1234", [⟨2, .zero [1, 2, 3, 4]⟩]),
    ("T09_V04", "reject", "br;q=2", [⟨1, .invalid⟩]),
    ("T09_V05", "reject", "zstd;q=1.001", [⟨3, .one [0, 0, 1]⟩]),
    ("T09_V06", "reject", "gzip;q=0, br;q=0.000", [⟨2, .zero []⟩, ⟨1, .zero [0, 0, 0]⟩]),
    ("T09_V07", "accept", "gzip", [⟨2, .omitted⟩]),
    ("T09_V08", "accept", "br;q=1.0, gzip;q=0.8", [⟨1, .one [0]⟩, ⟨2, .zero [8]⟩]),
    ("T09_V09", "accept", "zstd;q=0.5, br;q=0.75, gzip;q=0.25", [⟨3, .zero [5]⟩, ⟨1, .zero [7, 5]⟩, ⟨2, .zero [2, 5]⟩]),
    ("T09_V10", "accept", "gzip;q=0.2, gzip;q=0.9", [⟨2, .zero [2]⟩, ⟨2, .zero [9]⟩]),
    ("T09_V11", "accept", "br;q=1.000, zstd;q=0.125, gzip;q=0.5, *;q=0.1",
      [⟨1, .one [0, 0, 0]⟩, ⟨3, .zero [1, 2, 5]⟩, ⟨2, .zero [5]⟩, ⟨4, .zero [1]⟩]),
    ("T09_V12", "accept", "deflate, gzip;q=0.5", [⟨99, .omitted⟩, ⟨2, .zero [5]⟩])
  ]
  cases.map fun (vid, kind, hdr, items) =>
    let res := parseAcceptableEncodings items sup
    let maxW := res.foldl (fun m e => if m < e.milliWeight then e.milliWeight else m) 0
    mkVec vid "T09" kind
      [("accept_encoding_header", jStr hdr), ("supported_count", jNat sup.length)]
      [("entry_count", jNat res.length),
       ("bounded_le_4", jBool (res.length ≤ 4)),
       ("max_milli_weight", jNat maxW)]

-- T10: 12 vectors (6 over-cap Brotli/Zstd rejects + 6 within-cap configs)
private def t10Vectors : List String :=
  let cases : List (String × String × String × Bool × Nat × Nat × Bool × Nat) := [
    ("T10_V01", "reject", "brotli", false, 6, 22, false, 0),
    ("T10_V02", "reject", "brotli", false, 5, 22, false, 0),
    ("T10_V03", "reject", "brotli", false, 11, 24, false, 0),
    ("T10_V04", "reject", "zstd", false, 0, 0, false, 8388608),
    ("T10_V05", "reject", "zstd", false, 0, 0, true, 8388608),
    ("T10_V06", "reject", "zstd", false, 0, 0, false, 131072),
    ("T10_V07", "accept", "brotli", true, 5, 18, false, 0),
    ("T10_V08", "accept", "brotli", true, 4, 18, false, 0),
    ("T10_V09", "accept", "brotli", true, 5, 16, false, 0),
    ("T10_V10", "accept", "zstd", true, 0, 0, true, 131072),
    ("T10_V11", "accept", "zstd", true, 0, 0, true, 65536),
    ("T10_V12", "accept", "zstd", true, 0, 0, true, 32768)
  ]
  cases.map fun (vid, kind, codec, isFast, q, lgw, lowMem, winBytes) =>
    let ok := if codec == "brotli" then
      brotliWithinCap ⟨q, lgw⟩
    else
      zstdWithinCap ⟨if isFast then .speedFastest else .speedDefault, 1, lowMem, winBytes⟩
    mkVec vid "T10" kind
      [("codec", jStr codec), ("quality", jNat q), ("lgwin", jNat lgw),
       ("lower_mem", jBool lowMem), ("window_bytes", jNat winBytes)]
      [("within_mem_cap", jBool ok)]

-- T11: 12 vectors (6 escape/symlink-create rejects + 6 confined mount reads)
private def t11Vectors : List String :=
  let cases : List (String × String × String × GuestPath × List GuestPath) := [
    ("T11_V01", "reject", "../outside.txt", ⟨false, [.parent, .name 99]⟩, []),
    ("T11_V02", "reject", "sub/../../outside.txt", ⟨false, [.name 1, .parent, .parent, .name 99]⟩, []),
    ("T11_V03", "reject", "sub/link_esc", ⟨false, [.name 1, .name 3]⟩, [⟨false, [.parent, .parent, .name 99]⟩]),
    ("T11_V04", "reject", "link_out", ⟨false, [.name 1]⟩, [⟨false, [.parent, .name 99]⟩]),
    ("T11_V05", "reject", "link_abs", ⟨false, [.name 2]⟩, [⟨true, [.name 10, .name 11]⟩]),
    ("T11_V06", "reject", "a/b/../../../escape", ⟨false, [.name 1, .name 2, .parent, .parent, .parent, .name 99]⟩, []),
    ("T11_V07", "accept", "hello.txt", ⟨false, [.name 1]⟩, []),
    ("T11_V08", "accept", "sub/data.json", ⟨false, [.name 1, .name 2]⟩, []),
    ("T11_V09", "accept", "./hello.txt", ⟨false, [.cur, .name 1]⟩, []),
    ("T11_V10", "accept", "sub/../hello.txt", ⟨false, [.name 1, .parent, .name 2]⟩, []),
    ("T11_V11", "accept", "a/b/../c.txt", ⟨false, [.name 1, .name 2, .parent, .name 3]⟩, []),
    ("T11_V12", "accept", "link_in", ⟨false, [.name 1]⟩, [⟨false, [.name 2]⟩])
  ]
  cases.map fun (vid, kind, rawPath, gp, syms) =>
    let out := wasmOpenConfined [] gp syms
    mkVec vid "T11" kind
      [("guest_path", jStr rawPath), ("has_symlink_hop", jBool (!syms.isEmpty))]
      [("outcome", jStr (wasmOutcomeStr out)),
       ("confined_ok", jBool (match out with | .okConfined _ => true | _ => false)),
       ("symlink_create_eperm", jBool (wasmSymlinkCreate gp == .errPerm))]

-- T12: 12 vectors (6 rejected under empty/non-matching list + 6 allowed under unset/matching list)
private def t12Vectors : List String :=
  let cases : List (String × String × CrossProviderCfgInput × String × String × Nat) := [
    ("T12_V01", "reject", .explicitEmpty, "empty", "default", 1),
    ("T12_V02", "reject", .explicitEmpty, "empty", "kube-system", 2),
    ("T12_V03", "reject", .explicitEmpty, "empty", "tenant-a", 3),
    ("T12_V04", "reject", .explicitList [1], "list:default", "tenant-a", 3),
    ("T12_V05", "reject", .explicitList [1, 2], "list:default,kube-system", "tenant-b", 4),
    ("T12_V06", "reject", .explicitList [3], "list:tenant-a", "default", 1),
    ("T12_V07", "accept", .unset, "unset", "default", 1),
    ("T12_V08", "accept", .unset, "unset", "tenant-a", 3),
    ("T12_V09", "accept", .explicitList [1], "list:default", "default", 1),
    ("T12_V10", "accept", .explicitList [1, 3], "list:default,tenant-a", "tenant-a", 3),
    ("T12_V11", "accept", .explicitList [2, 4], "list:kube-system,tenant-b", "tenant-b", 4),
    ("T12_V12", "accept", .explicitList [1, 2, 3, 4], "list:default,kube-system,tenant-a,tenant-b", "kube-system", 2)
  ]
  cases.map fun (vid, kind, cfg, cfgLabel, nsName, nsId) =>
    let allowed := isCrossProviderNsAllowed cfg nsId
    mkVec vid "T12" kind
      [("config_mode", jStr cfgLabel), ("namespace", jStr nsName)]
      [("allowed", jBool allowed)]

def main : IO Unit := do
  let allVecs :=
    t01Vectors ++ t02Vectors ++ t03Vectors ++ t04Vectors ++
    t05Vectors ++ t06Vectors ++ t07Vectors ++ t08Vectors ++
    t09Vectors ++ t10Vectors ++ t11Vectors ++ t12Vectors
  let outJson :=
    "{\n" ++
    "  \"schema_version\": \"1.0.0\",\n" ++
    "  \"generator\": \"lean/EmitGoldenVectors.lean\",\n" ++
    "  \"upstream_target\": \"traefik/traefik@v3.8.3\",\n" ++
    "  \"total_vectors\": " ++ jNat allVecs.length ++ ",\n" ++
    "  \"vectors\": [\n    " ++
    String.intercalate ",\n    " allVecs ++
    "\n  ]\n}\n"
  IO.FS.writeFile "../artifacts/golden_vectors.json" outJson
  IO.println ("EMITTED_GOLDEN_VECTORS total=" ++ toString allVecs.length)
