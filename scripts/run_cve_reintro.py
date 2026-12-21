#!/usr/bin/env python3
"""Standalone Dual-Layer Native Windows Pure-Go Targeted `pkg/...` Parity & 12/12 TempDir CVE-Reintro Runner.

Executes:
  1) Layer 1A external black-box parity (`harness/parity_test.go`, `CGO_ENABLED=0`, `GOTOOLCHAIN=local`),
  2) Layer 1B clean white-box baseline across all 10 targeted `pkg/...` subpackages (`144/144` golden vectors) in TempDir,
  3) Layer 2 isolated `TemporaryDirectory()` CVE-reintroduction across all 12 surgical reverse patches,
  4) Dynamic surrogate-to-anchor correlation (`corr >= 0.85`, fail-closed on U-curve divergence) and `live_repo_unchanged`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from scripts.run_go_witness import SUBPKG_WHITEBOX_MAP
from scripts.trust_audit import classify_reintro_verdict


def snapshot_tree(root: Path) -> dict[str, tuple[int, int]]:
    snap: dict[str, tuple[int, int]] = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if ".git" in p.relative_to(root).parts:
            continue
        st = p.stat()
        snap[p.relative_to(root).as_posix()] = (st.st_mtime_ns, st.st_size)
    return snap


def pearson(xs: list[float], ys: list[float]) -> float:
    n = len(xs)
    if n == 0 or len(ys) != n:
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    dx = sum((x - mx) ** 2 for x in xs)
    dy = sum((y - my) ** 2 for y in ys)
    if dx == 0.0 or dy == 0.0:
        return 0.0
    return num / math.sqrt(dx * dy)


def base_go_env(vectors_path: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["CGO_ENABLED"] = "0"
    env["GOTOOLCHAIN"] = "local"
    env["GOPROXY"] = "off"
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["PYTHONUTF8"] = "1"
    env["TRAEFIK_CODECERT_VECTORS_PATH"] = str(vectors_path)
    return env


def run_all(repo_root: Path, spec_path: Path) -> dict[str, Any]:
    traefik_src = repo_root / "third_party" / "traefik"
    vec_path = repo_root / "artifacts" / "golden_vectors.json"
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    cases_spec: list[dict[str, Any]] = spec["cases"]

    before_snap = snapshot_tree(traefik_src)
    env = base_go_env(vec_path)

    # 1. Layer 1A: external black-box harness (`harness/parity_test.go`)
    r1a = subprocess.run(
        ["go", "test", "-v", "-count=1", "./..."],
        cwd=str(repo_root / "harness"),
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
    )
    l1a_match = re.search(r"LAYER1A_BLACKBOX_PARITY checked=(\d+) pearson_r=([0-9.]+)", r1a.stdout)
    l1a_ok = r1a.returncode == 0 and l1a_match is not None

    # 2. Layer 1B: clean baseline + all 144/144 golden vectors across 10 targeted `pkg/...` subpackages in TempDir
    l1b_checked = 0
    l1b_mismatches = 0
    l1b_xs: list[float] = []
    l1b_ys: list[float] = []
    l1b_subpkg_ok = True
    l1b_details: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="traefik_clean_base_") as td:
        dst = Path(td) / "traefik"
        shutil.copytree(traefik_src, dst, ignore=shutil.ignore_patterns(".git"))
        for subpkg, wb_name in SUBPKG_WHITEBOX_MAP.items():
            subpkg_rel = subpkg.removeprefix("./")
            shutil.copy2(repo_root / "patches" / wb_name, dst / subpkg_rel / wb_name)

        subpkgs = list(SUBPKG_WHITEBOX_MAP.keys())
        r1b = subprocess.run(
            ["go", "test", "-v", "-count=1", *subpkgs, "-run", "^TestCodeCert_"],
            cwd=str(dst),
            env=env,
            capture_output=True,
            text=True,
            timeout=600,
        )
        if r1b.returncode != 0:
            l1b_subpkg_ok = False
        for m in re.finditer(
            r"CODECERT_PARITY_(T\d+) checked=(\d+) mismatches=(\d+) xs=([01,]+) ys=([01,]+)",
            r1b.stdout,
        ):
            tid, chk_s, mis_s, xs_s, ys_s = m.groups()
            chk = int(chk_s)
            mis = int(mis_s)
            l1b_checked += chk
            l1b_mismatches += mis
            l1b_xs.extend(float(v) for v in xs_s.split(",") if v)
            l1b_ys.extend(float(v) for v in ys_s.split(",") if v)
            l1b_details.append({"advisory": tid, "checked": chk, "mismatches": mis})

    l1b_corr = pearson(l1b_xs, l1b_ys)
    l1b_ok = l1b_subpkg_ok and l1b_checked >= 144 and l1b_mismatches == 0 and l1b_corr >= 0.85

    # 3. Layer 2: isolated TempDir CVE-reintro across all 12 surgical reverse patches
    verify_axioms_txt = (repo_root / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    results: list[dict[str, Any]] = []
    lean_surrogate: list[float] = [0.0]
    go_anchor: list[float] = [0.0 if l1b_ok else 1.0]

    for c in cases_spec:
        case_id = c["case_id"]
        patch_rel = c["patch"]
        expected_sha = c["patch_sha256"]
        witness_token = c["expected_tokens"][0]
        subpkg = c["verifier_cmd"][2]
        test_name = c["verifier_cmd"][3]
        lean_file = c.get("lean_disproof_file", "")
        lean_thm = c.get("lean_disproof_theorem", "")

        patch_file = repo_root / patch_rel
        actual_sha = hashlib.sha256(patch_file.read_bytes()).hexdigest()
        sha_ok = actual_sha == expected_sha

        with tempfile.TemporaryDirectory(prefix=f"traefik_reintro_{case_id}_") as td:
            dst = Path(td) / "traefik"
            shutil.copytree(traefik_src, dst, ignore=shutil.ignore_patterns(".git"))
            chk = subprocess.run(
                ["git", "apply", "--check", str(patch_file)],
                cwd=str(dst),
                capture_output=True,
                text=True,
            )
            if chk.returncode != 0:
                verdict = "FAIL_PATCH_APPLY_CHECK"
                rc = chk.returncode
            else:
                ap = subprocess.run(
                    ["git", "apply", str(patch_file)],
                    cwd=str(dst),
                    capture_output=True,
                    text=True,
                )
                if ap.returncode != 0:
                    verdict = "FAIL_PATCH_APPLY"
                    rc = ap.returncode
                else:
                    wb_name = SUBPKG_WHITEBOX_MAP[subpkg]
                    subpkg_rel = subpkg.removeprefix("./")
                    shutil.copy2(repo_root / "patches" / wb_name, dst / subpkg_rel / wb_name)
                    run_t = subprocess.run(
                        ["go", "test", "-v", "-count=1", subpkg, "-run", f"^{test_name}$"],
                        cwd=str(dst),
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=600,
                    )
                    rc = run_t.returncode
                    verdict = classify_reintro_verdict(rc, run_t.stdout, run_t.stderr, witness_token)

        caught = verdict == "PASS_BUG_CAUGHT" and sha_ok
        olean_rel = lean_file.removeprefix("lean/").removesuffix(".lean") + ".olean"
        olean_exists = (repo_root / "lean" / ".lake" / "build" / "lib" / "lean" / olean_rel).is_file()
        thm_pinned = bool(lean_thm) and f"'{lean_thm}' does not depend on any axioms" in verify_axioms_txt
        lean_ok = bool(lean_file) and (repo_root / lean_file).is_file() and olean_exists and thm_pinned
        lean_surrogate.append(1.0 if lean_ok else 0.0)
        go_anchor.append(1.0 if caught else 0.0)
        results.append({
            "case_id": case_id,
            "subpkg": subpkg,
            "patch": patch_rel,
            "patch_sha256": actual_sha,
            "patch_sha256_verified": sha_ok,
            "witness_token": witness_token,
            "exit_code": rc,
            "verdict": verdict if sha_ok else "FAIL_PATCH_SHA_MISMATCH",
            "passed": caught,
        })

    after_snap = snapshot_tree(traefik_src)
    live_unchanged = before_snap == after_snap
    reintro_corr = pearson(lean_surrogate, go_anchor)
    passed_cases = sum(1 for r in results if r["passed"])
    all_passed = (
        l1a_ok
        and l1b_ok
        and l1b_checked >= 120
        and l1b_corr >= 0.85
        and reintro_corr >= 0.85
        and passed_cases == len(cases_spec)
        and live_unchanged
    )

    return {
        "schema_version": "1.0.0",
        "repo_root": ".",
        "upstream_target": "traefik/traefik@v3.8.3",
        "passed": all_passed,
        "verdict": "PASS_DUAL_LAYER_PARITY_AND_REINTRO" if all_passed else "FAIL_DUAL_LAYER_PARITY_AND_REINTRO",
        "live_repo_unchanged": live_unchanged,
        "layer1a_blackbox": {
            "passed": l1a_ok,
            "checked_vectors": int(l1a_match.group(1)) if l1a_match else 0,
            "pearson_r": float(l1a_match.group(2)) if l1a_match else 0.0,
        },
        "layer1b_whitebox_parity": {
            "passed": l1b_ok,
            "subpackages_tested": len(SUBPKG_WHITEBOX_MAP),
            "checked_vectors": l1b_checked,
            "mismatches": l1b_mismatches,
            "pearson_r": round(l1b_corr, 6),
            "u_curve_divergence": (not l1b_ok) or (l1b_corr < 0.85),
            "by_advisory": sorted(l1b_details, key=lambda d: d["advisory"]),
        },
        "layer2_cve_reintro": {
            "total_cases": len(cases_spec),
            "passed_cases": passed_cases,
            "surrogate_anchor_pearson_r": round(reintro_corr, 6),
            "cases": results,
        },
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Run TraefikCodeCert Dual-Layer Parity & CVE-Reintro")
    parser.add_argument("repo_root", nargs="?", default=".")
    parser.add_argument("--spec", default="artifacts/cve_reintro_spec.json")
    parser.add_argument("--write", default="")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv[1:])

    repo_root = Path(args.repo_root).resolve()
    spec_path = Path(args.spec)
    if not spec_path.is_absolute():
        spec_path = repo_root / spec_path
    report = run_all(repo_root, spec_path)
    rendered = json.dumps(report, indent=2 if args.pretty else None) + "\n"
    if args.write:
        Path(args.write).write_text(rendered, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(rendered)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
