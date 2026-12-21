/-
  TraefikCodeCert.Spec.BoundsSandbox — Tier-2 Executable Model (Pillar IV: T09–T12)
  Targets in `traefik/traefik v3.8.3`:
    - T09 (GHSA-jh7r-pf92-7jp8): `pkg/middlewares/compress/acceptencoding.go` (`parseAcceptableEncodings`, `parseQValue`)
    - T10 (GHSA-3rh5-223h-cpwr + GHSA-x5pf-cqh3-2gv8): `pkg/middlewares/compress/compress.go` (Brotli + Zstd memory caps)
    - T11 (GHSA-mr26-95m4-7g93): `pkg/plugins/{wasip_mounts,wazero_mounts,middlewarewasm,wasip}.go` (`os.Root` confinement)
    - T12 (GHSA-wggr-xpvg-397w): `pkg/provider/kubernetes/{crd,gateway,ingress}/kubernetes.go` (`*[]string` empty deny-all)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound).
-/

namespace TraefikCodeCert.Spec.BoundsSandbox

/-! ### T09: Compress `Accept-Encoding` Bounded Allocation & RFC 9110 `qvalue` (`acceptencoding.go`) -/

inductive QToken where
  | omitted
  | zero (decDigits : List Nat)
  | one (decDigits : List Nat)
  | invalid
  deriving DecidableEq, Repr

def allDigits : List Nat → Bool
  | [] => true
  | d :: ds => (d ≤ 9) && allDigits ds

def allZeroDigits : List Nat → Bool
  | [] => true
  | d :: ds => (d == 0) && allZeroDigits ds

def decimalsToMilli : List Nat → Nat
  | [] => 0
  | [d1] => d1 * 100
  | [d1, d2] => d1 * 100 + d2 * 10
  | d1 :: d2 :: d3 :: _ => d1 * 100 + d2 * 10 + d3

/-- Patched `v3.8.3` `parseQValue`: exact RFC 9110 `qvalue = ("0" ["." 0*3DIGIT]) / ("1" ["." 0*3("0")])` in milli-units `0..1000`. -/
def parseQValueMilli (q : QToken) : Nat :=
  match q with
  | .omitted => 1000
  | .zero ds =>
    if ds.length ≤ 3 && allDigits ds then decimalsToMilli ds else 0
  | .one ds =>
    if ds.length ≤ 3 && allZeroDigits ds then 1000 else 0
  | .invalid => 0

structure AcceptItem where
  encId : Nat
  q : QToken
  deriving DecidableEq, Repr

structure ParsedEnc where
  encId : Nat
  milliWeight : Nat
  deriving DecidableEq, Repr

def natInList (x : Nat) : List Nat → Bool
  | [] => false
  | y :: ys => (x == y) || natInList x ys

def encInParsed (id : Nat) : List ParsedEnc → Bool
  | [] => false
  | e :: es => (e.encId == id) || encInParsed id es

def upsertMaxWeight (id w : Nat) : List ParsedEnc → List ParsedEnc
  | [] => [{ encId := id, milliWeight := w }]
  | e :: es =>
    if e.encId == id then
      { encId := e.encId, milliWeight := if e.milliWeight < w then w else e.milliWeight } :: es
    else
      e :: upsertMaxWeight id w es

def parseAcceptableStep (supported : List Nat) (acc : List ParsedEnc) (it : AcceptItem) : List ParsedEnc :=
  if !natInList it.encId supported then
    acc
  else
    let w := parseQValueMilli it.q
    if w == 0 then
      acc
    else
      upsertMaxWeight it.encId w acc

def parseAcceptableAux (supported : List Nat) : List AcceptItem → List ParsedEnc → List ParsedEnc
  | [], acc => acc
  | it :: rest, acc => parseAcceptableAux supported rest (parseAcceptableStep supported acc it)

/-- Patched `v3.8.3` `parseAcceptableEncodings`: deduplicates per supported encoding, bounding entries `≤ supported.length`. -/
def parseAcceptableEncodings (items : List AcceptItem) (supported : List Nat) : List ParsedEnc :=
  parseAcceptableAux supported items []

/-- Historical buggy `T09`: appended a new slice entry on every repeated token without deduplication. -/
def parseAcceptableEncodings_buggy_T09 (items : List AcceptItem) (supported : List Nat) : List ParsedEnc :=
  items.foldl (fun acc it =>
    if !natInList it.encId supported then acc
    else
      let w := parseQValueMilli it.q
      if w == 0 then acc else acc ++ [{ encId := it.encId, milliWeight := w }]) []

/-! ### T10: Compress Middleware Brotli & Zstd Memory Caps (`pkg/middlewares/compress/compress.go`) -/

structure BrotliOpts where
  quality : Nat
  lgWin : Nat
  deriving DecidableEq, Repr

inductive ZstdLevel where
  | speedFastest
  | speedDefault
  | speedBetter
  | speedBest
  deriving DecidableEq, Repr

structure ZstdOpts where
  level : ZstdLevel
  concurrency : Nat
  lowerEncoderMem : Bool
  windowBytes : Nat
  deriving DecidableEq, Repr

/-- Patched `v3.8.3` Brotli options (`brotli.WriterOptions{Quality: 5, LGWin: 18}`). -/
def traefikBrotliOpts : BrotliOpts := { quality := 5, lgWin := 18 }

/-- Historical buggy `T10a` default `brotli.NewWriter(rw)` (`Quality: 6, LGWin: 22`). -/
def buggyBrotliOpts_T10a : BrotliOpts := { quality := 6, lgWin := 22 }

/-- Patched `v3.8.3` Zstd options (`SpeedFastest`, concurrency 1, `LowerEncoderMem: true`, `128 KiB` window). -/
def traefikZstdOpts : ZstdOpts :=
  { level := .speedFastest, concurrency := 1, lowerEncoderMem := true, windowBytes := 131072 }

/-- Historical buggy `T10b` default `zstd.NewWriter(rw)` (`SpeedDefault`, concurrency 4, `LowerEncoderMem: false`, `8 MiB` window). -/
def buggyZstdOpts_T10b : ZstdOpts :=
  { level := .speedDefault, concurrency := 4, lowerEncoderMem := false, windowBytes := 8388608 }

def brotliWithinCap (o : BrotliOpts) : Bool :=
  (o.quality ≤ 5) && (o.lgWin ≤ 18)

def zstdWithinCap (o : ZstdOpts) : Bool :=
  (o.level == .speedFastest) && (o.concurrency == 1) && o.lowerEncoderMem && (o.windowBytes ≤ 131072)

/-- Worst-case per-writer memory upper bound in KiB matching upstream Traefik comments (`< 4 MiB` Brotli, `< 1 MiB` Zstd). -/
def brotliWriterMemKiB (o : BrotliOpts) : Nat :=
  if brotliWithinCap o then 3840 else 12288

def zstdWriterMemKiB (o : ZstdOpts) : Nat :=
  if zstdWithinCap o then 960 else 18432

/-! ### T11: WASM Plugin `os.Root` Mount & Symlink Confinement (`pkg/plugins/{wasip,wazero}_mounts.go`) -/

inductive PathSeg where
  | cur
  | parent
  | name (id : Nat)
  deriving DecidableEq, Repr

structure GuestPath where
  isAbs : Bool
  segs : List PathSeg
  deriving DecidableEq, Repr

inductive WasmFsOutcome where
  | okConfined (relPath : List Nat)
  | errPerm
  | errLoop
  | escapedHost
  deriving DecidableEq, Repr

def maxSymlinkHops : Nat := 40

/-- Clean path stack normalization strictly beneath mount root (returns `none` on `..` escape). -/
def cleanUnderRootAux : List Nat → List PathSeg → Option (List Nat)
  | stack, [] => some stack
  | stack, .cur :: rest => cleanUnderRootAux stack rest
  | [], .parent :: _ => none
  | _ :: stack, .parent :: rest => cleanUnderRootAux stack rest
  | stack, .name id :: rest => cleanUnderRootAux (id :: stack) rest

/-- Patched `v3.8.3` `joinRel(dir, p)`: rejects absolute paths and any `..` escaping beneath mount root. -/
def joinRel (dirStack : List Nat) (p : GuestPath) : Option (List Nat) :=
  if p.isAbs then none else cleanUnderRootAux dirStack p.segs

/-- Parent directory of a reversed path stack (drops the symlink's own basename, matching `path.Dir(rel)`). -/
def parentDir : List Nat → List Nat
  | [] => []
  | _ :: parent => parent

/-- Resolve a chain of symlink hops relative to each symlink's parent directory under `os.Root` (`maxSymlinks = 40`). -/
def resolveUnderRoot : Nat → List Nat → List GuestPath → WasmFsOutcome
  | _, cur, [] => .okConfined cur
  | 0, _, _ :: _ => .errLoop
  | fuel + 1, cur, nextTarget :: rest =>
    match joinRel (parentDir cur) nextTarget with
    | none => .errPerm
    | some nextCur => resolveUnderRoot fuel nextCur rest

/-- Patched `v3.8.3` WASM guest open operation (using `os.Root` / `confineMounts`). -/
def wasmOpenConfined (dirStack : List Nat) (p : GuestPath) (symlinkTargets : List GuestPath) : WasmFsOutcome :=
  match joinRel dirStack p with
  | none => .errPerm
  | some base => resolveUnderRoot maxSymlinkHops base symlinkTargets

/-- Patched `v3.8.3` `rootFS.Symlink` & `confinedSystem.PathSymlink`: always returns `EPERM`. -/
def wasmSymlinkCreate (_target : GuestPath) : WasmFsOutcome :=
  .errPerm

/-- Historical buggy `T11`: `WithDirMount` followed absolute/escaping symlinks outside the mount. -/
def wasmOpen_buggy_T11 (dirStack : List Nat) (p : GuestPath) (symlinkTargets : List GuestPath) : WasmFsOutcome :=
  match joinRel dirStack p with
  | none => .escapedHost
  | some base =>
    match symlinkTargets with
    | [] => .okConfined base
    | t :: _ =>
      match joinRel (parentDir base) t with
      | none => .escapedHost
      | some nextCur => .okConfined nextCur

/-! ### T12: Kubernetes `crossProviderNamespaces` Empty-List Deny-All (`crd`, `gateway`, `ingress`) -/

/-- Configuration input before Go decoding (unset vs explicit `[]` vs explicit non-empty list). -/
inductive CrossProviderCfgInput where
  | unset
  | explicitEmpty
  | explicitList (nsIds : List Nat)
  deriving DecidableEq, Repr

/-- Patched `v3.8.3` `*[]string` decoding preserves the distinction between `nil` and `&[]string{}`. -/
def decodeCrossProviderPtr (cfg : CrossProviderCfgInput) : Option (List Nat) :=
  match cfg with
  | .unset => none
  | .explicitEmpty => some []
  | .explicitList xs => some xs

/-- Historical buggy `T12` `[]string` decoding collapsed `crossProviderNamespaces: []` into `nil` slice. -/
def decodeCrossProviderSlice_buggy_T12 (cfg : CrossProviderCfgInput) : Option (List Nat) :=
  match cfg with
  | .unset => none
  | .explicitEmpty => none
  | .explicitList xs => some xs

/-- Patched `v3.8.3` `isCrossProviderNamespaceAllowed(allowList *[]string, namespace string)`. -/
def isCrossProviderNsAllowed (cfg : CrossProviderCfgInput) (nsId : Nat) : Bool :=
  match decodeCrossProviderPtr cfg with
  | none => true
  | some allowList => natInList nsId allowList

/-- Historical buggy `T12` `isCrossProviderNamespaceAllowed` after `[]string` nil-collapse. -/
def isCrossProviderNsAllowed_buggy_T12 (cfg : CrossProviderCfgInput) (nsId : Nat) : Bool :=
  match decodeCrossProviderSlice_buggy_T12 cfg with
  | none => true
  | some allowList => natInList nsId allowList

end TraefikCodeCert.Spec.BoundsSandbox
