#!/usr/bin/env python3
"""End-to-end verification test suite for TraefikCodeCert (traefik/traefik v3.8.3)."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path

from scripts.audit_live_traefik import run_audit
from scripts.export_hf_bugs import build_export
from scripts.trust_audit import compute_boundary, run_self_test

REPO_ROOT = Path(__file__).resolve().parent.parent

ALLOWED_PUBLIC_CODECERT_SLUGS: frozenset[str] = frozenset({
    "traefik-codecert",
    "caddy-codecert",
    "nats-codecert",
    "libcrux-codecert",
    "wasmtime-codecert",
    "rustls-codecert",
    "hickory-codecert",
    "libp2p-codecert",
    "pingora-codecert",
    "iroh-codecert",
})

# Split literals so this test file never self-triggers workstation-path leak scans.
WIN_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[/\\]{1,2}(?:Use" + r"rs|Anti" + r"gravity)|App" + r"Data[/\\]Local[/\\]Temp)",
    re.IGNORECASE,
)
CODECERT_SLUG_RE = re.compile(r"\b[a-z0-9_-]+-codecert\b")


def test_constellation_core_pin_verbatim() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "constellation_core_pin.json").read_text(encoding="utf-8"))
    core_path = REPO_ROOT / pin["vendored_path"]
    assert core_path.is_file()
    raw = core_path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == pin["sha256"]
    assert pin["sha256"] == "b17074225f7f1801c95fa673a6e5383490ef1e4df7ee68d5443efc2cff6737d0"
    assert pin["verbatim_unmodified"] is True
    assert pin["excluded_from_tier1_denominator"] is True


def test_upstream_pin_matches_live_third_party_when_present() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    assert pin["tag"] == "v3.8.3"
    assert pin["commit_sha"] == "c2f95b0c01003af5c1807f2fe7d1ab75948b8de0"
    assert pin["license"] == "MIT"
    assert pin["pinned_files_count"] == len(pin["files"]) == len(pin["file_sha256"])
    assert pin["pinned_files_count"] >= 20

    tp = REPO_ROOT / "third_party" / "traefik"
    if tp.is_dir():
        for rel, expected_sha in pin["file_sha256"].items():
            p = tp / rel
            assert p.is_file(), f"Missing upstream file: {rel}"
            lf_bytes = p.read_bytes().replace(b"\r\n", b"\n")
            assert hashlib.sha256(lf_bytes).hexdigest() == expected_sha, f"SHA mismatch on {rel}"


def test_trust_audit_self_test_and_dual_tcb_boundary() -> None:
    st = run_self_test()
    assert st["passed"] is True
    assert st["total_checks"] >= 8
    names = {c["name"] for c in st["checks"]}
    assert "FAIL_SILENT_PASS_MIRAGE" in names
    assert "reject_corrupt_patch_apply" in names
    assert "anti_goodhart_vendor_excluded" in names

    rep = compute_boundary(REPO_ROOT, max_tier1_ratio=0.05)
    assert rep["passed"] is True
    assert rep["anti_goodhart_vendor_excluded"] is True
    assert rep["vendor_sha256_verified"] is True
    assert rep["lean_violations"] == []
    assert rep["go_violations"] == []

    four = rep["four_strata_project_owned"]
    assert four["tier1_ratio"] <= 0.05
    assert four["strata_sum_matches_total"] is True
    assert four["disjoint_proof_lean_loc"] == four["stratum3_disjoint_proof_loc"]

    saved = json.loads((REPO_ROOT / "artifacts" / "trust_boundary_report.json").read_text(encoding="utf-8"))
    assert saved["four_strata_project_owned"] == four
    assert saved["five_strata_full_repo"] == rep["five_strata_full_repo"]


def test_lean_guard_msgs_axiom_ceiling_and_exact_split() -> None:
    va_text = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    ch_text = (REPO_ROOT / "lean" / "Challenge.lean").read_text(encoding="utf-8")

    info_lines = [line.strip() for line in va_text.splitlines() if line.strip().startswith("/-- info:")]
    assert len(info_lines) == 98
    zero_ax = 0
    propext_only = 0
    for line in info_lines:
        assert "Classical.choice" not in line, f"Disallowed Classical.choice: {line}"
        assert "Quot.sound" not in line, f"Disallowed Quot.sound: {line}"
        assert "sorryAx" not in line, f"Disallowed sorryAx: {line}"
        if "does not depend on any axioms" in line:
            zero_ax += 1
        elif "depends on axioms: [propext]" in line:
            propext_only += 1
        else:
            raise AssertionError(f"Unexpected axiom line: {line}")
    assert (zero_ax, propext_only) == (86, 12)

    ch_info = [line.strip() for line in ch_text.splitlines() if line.strip().startswith("/-- info:")]
    assert len(ch_info) == 25
    for line in ch_info:
        assert "Classical.choice" not in line
        assert "Quot.sound" not in line
        assert "sorryAx" not in line


def test_lean_negative_controls_lowercase_ntfs_safe() -> None:
    neg_dir = REPO_ROOT / "lean" / "neg"
    neg_files = sorted(neg_dir.glob("*.lean"))
    assert len(neg_files) == 12
    # Case-sensitive check safe on Windows NTFS
    assert [p.name for p in neg_files if p.name.startswith("Neg")] == []
    assert all(p.name.startswith("neg_") for p in neg_files)


def test_palomar_comparator_and_formalization_consistency() -> None:
    comp = json.loads((REPO_ROOT / "comparator.json").read_text(encoding="utf-8"))
    comp_domain = json.loads((REPO_ROOT / "comparator" / "traefik.json").read_text(encoding="utf-8"))
    assert comp == comp_domain
    assert comp["lake_dir"] == "lean"
    assert comp["solution_module"] == "TraefikCodeCert"
    assert comp["challenge_module"] == "Challenge"
    assert comp["permitted_axioms"] == ["propext"]
    assert len(comp["theorems"]) == 25

    h = hashlib.sha256()
    h.update(b"comparator-hash-v1\x00")
    for rel in sorted(comp["file_sha256"].keys()):
        raw = (REPO_ROOT / rel).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == comp["file_sha256"][rel]
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(raw)
        h.update(b"\x00")
    assert comp["comparator_hash"] == h.hexdigest()

    fy = (REPO_ROOT / "formalization.yaml").read_text(encoding="utf-8")
    assert f'comparator_hash: "{comp["comparator_hash"]}"' in fy
    assert "lean_pos_files: 52" in fy
    assert "lean_neg_files: 12" in fy
    assert "total_vectors: 144" in fy


def test_golden_vectors_and_cross_doc_count_lock() -> None:
    gv = json.loads((REPO_ROOT / "artifacts" / "golden_vectors.json").read_text(encoding="utf-8"))
    total = gv["total_vectors"]
    assert total == 144
    assert len(gv["vectors"]) == total
    accepts = sum(1 for v in gv["vectors"] if v["kind"] == "accept")
    rejects = sum(1 for v in gv["vectors"] if v["kind"] == "reject")
    assert accepts == 72 and rejects == 72

    for rel in ("README.md", "llms.txt", "docs/REPORT.md", "formalization.yaml"):
        txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert str(total) in txt, f"total_vectors={total} missing from {rel}"


def test_patches_cve_reintro_and_hf_v13_export_parity() -> None:
    spec = json.loads((REPO_ROOT / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    rc_rec = json.loads((REPO_ROOT / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8"))
    go_rec = json.loads((REPO_ROOT / "artifacts" / "go_parity_reintro_receipt.json").read_text(encoding="utf-8"))
    hf_exp = json.loads((REPO_ROOT / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
    seeds = json.loads((REPO_ROOT / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8"))

    assert len(spec["cases"]) == 12
    assert rc_rec["passed"] is True
    assert rc_rec["live_repo_unchanged"] is True
    assert len(rc_rec["cases"]) == 12
    assert all(c["verdict"] == "PASS_BUG_CAUGHT" for c in rc_rec["cases"])

    assert go_rec["passed"] is True
    assert go_rec["live_repo_unchanged"] is True
    assert go_rec["layer1b_whitebox_parity"]["checked_vectors"] == 144
    assert go_rec["layer1b_whitebox_parity"]["mismatches"] == 0
    assert go_rec["layer1b_whitebox_parity"]["pearson_r"] >= 0.85
    assert go_rec["layer1b_whitebox_parity"]["u_curve_divergence"] is False
    assert go_rec["layer2_cve_reintro"]["passed_cases"] == 12
    assert go_rec["layer2_cve_reintro"]["surrogate_anchor_pearson_r"] >= 0.85

    # Recompute export deterministically and verify 17-column REAL_CODE_BUGS_SCHEMA
    rebuilt = build_export(REPO_ROOT)
    assert rebuilt == hf_exp
    assert hf_exp["row_count"] == 12
    assert hf_exp["auto_embargo_latched"] is False

    required_17_cols = {
        "bug_id",
        "repo",
        "language",
        "domain",
        "category",
        "advisory_id",
        "upstream_repo",
        "upstream_commit",
        "target_files",
        "patch_diff",
        "lean_disproof_theorem",
        "lean_file",
        "github_permalink",
        "witness_token",
        "cve_reintro_status",
        "version_doi",
        "license",
    }
    exported_target_files: set[str] = set()
    for row in hf_exp["rows"]:
        assert required_17_cols.issubset(row.keys())
        assert row["repo"] == "traefik-codecert"
        assert row["language"] == "go"
        assert row["domain"] == "go_cloud_native_proxy"
        assert row["category"] == "historical_cve"
        assert isinstance(row["target_files"], str) and len(row["target_files"]) > 0
        for tf in row["target_files"].split(","):
            exported_target_files.add(tf.strip())
        patch_bytes = (REPO_ROOT / row["patch"]).read_bytes()
        assert hashlib.sha256(patch_bytes).hexdigest() == row["patch_sha256"]
        assert row["patch_diff"] == patch_bytes.decode("utf-8")
        assert row["cve_reintro_status"] == "PASS_BUG_CAUGHT"
        assert row["license"] == "MIT"

    # Harbor v1.3 seeds strict 0-overlap firewall
    assert seeds["seed_count"] == 4
    assert seeds["isolated_from_public_hf_export"] is True
    assert seeds["overlap_with_hf_export_count"] == 0
    for seed in seeds["seeds"]:
        assert seed["harbor_schema_version"] == "1.3"
        for tf in seed["target_files"]:
            assert tf not in exported_target_files, f"Harbor seed overlaps HF export target file: {tf}"

    tp = REPO_ROOT / "third_party" / "traefik"
    if tp.is_dir():
        for c in spec["cases"]:
            chk = subprocess.run(
                ["git", "-C", str(tp), "apply", "--check", str(REPO_ROOT / c["patch"])],
                capture_output=True,
                text=True,
            )
            assert chk.returncode == 0, f"git apply --check failed on {c['patch']}: {chk.stderr}"


def test_offline_live_audit_clear_and_no_unpatched_defects() -> None:
    saved = json.loads((REPO_ROOT / "artifacts" / "live_audit_report.json").read_text(encoding="utf-8"))
    assert saved["auto_embargo_latched"] is False
    assert saved["unpatched_defects_found"] == 0
    assert saved["status"] == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
    tp = REPO_ROOT / "third_party" / "traefik"
    if tp.is_dir():
        live = run_audit(REPO_ROOT)
        assert live == saved


def test_ux_budgets_zero_path_leaks_and_allowlist_hygiene() -> None:
    readme = REPO_ROOT / "README.md"
    llms = REPO_ROOT / "llms.txt"
    agents = REPO_ROOT / "AGENTS.md"
    assert readme.stat().st_size <= 8192
    assert llms.stat().st_size <= 2560
    assert agents.stat().st_size <= 2048

    excluded = {".git", "third_party", ".lake", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"}
    text_exts = {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".cff", ".py", ".go", ".lean", ".diff", ".svg"}
    for p in sorted(REPO_ROOT.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(REPO_ROOT)
        if any(part in excluded for part in rel.parts):
            continue
        if p.suffix.lower() not in text_exts:
            continue
        content = p.read_text(encoding="utf-8")
        assert "\r\n" not in content, f"CRLF detected in {rel.as_posix()}"
        assert not WIN_PATH_RE.search(content), f"Workstation path leak in {rel.as_posix()}"
        for slug in CODECERT_SLUG_RE.findall(content):
            assert slug in ALLOWED_PUBLIC_CODECERT_SLUGS, f"Non-allowlisted codecert slug {slug!r} in {rel.as_posix()}"
