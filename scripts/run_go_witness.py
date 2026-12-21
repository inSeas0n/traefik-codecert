#!/usr/bin/env python3
"""Run a single TraefikCodeCert targeted `pkg/...` white-box Go witness test inside an isolated TempDir copy.

Invoked by `rc trust-audit cve-reintro` and `scripts/run_cve_reintro.py`.
Compiles ONLY the exact touched Go subpackage under `CGO_ENABLED=0`, `GOTOOLCHAIN=local`, `GOPROXY=off`.
Never mutates the live workspace when executed inside a TemporaryDirectory() clone.
Fails closed on Go compile errors so a broken build can never masquerade as a caught bug.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

# Maps each targeted subpackage to its disposable white-box test source under `patches/`.
SUBPKG_WHITEBOX_MAP: dict[str, str] = {
    "./pkg/provider/file": "codecert_file_test.go",
    "./pkg/server": "codecert_server_test.go",
    "./pkg/tcp": "codecert_tcp_test.go",
    "./pkg/proxy/httputil": "codecert_httputil_test.go",
    "./pkg/middlewares/ingressnginx/snippet": "codecert_snippet_test.go",
    "./pkg/server/service/kerberos": "codecert_kerberos_test.go",
    "./pkg/proxy/fast": "codecert_fast_test.go",
    "./pkg/middlewares/compress": "codecert_compress_test.go",
    "./pkg/plugins": "codecert_plugins_test.go",
    "./pkg/provider/kubernetes/crd": "codecert_k8s_crd_test.go",
}


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("usage: run_go_witness.py <subpkg> <TestName> [expected_witness_token]", file=sys.stderr)
        return 2
    subpkg = argv[1]
    test_name = argv[2]
    expected_token = argv[3] if len(argv) >= 4 else ""

    if subpkg not in SUBPKG_WHITEBOX_MAP:
        print(f"UNKNOWN_SUBPKG: {subpkg}", file=sys.stderr)
        return 2

    repo_root = Path.cwd().resolve()
    wb_filename = SUBPKG_WHITEBOX_MAP[subpkg]
    wb_src = repo_root / "patches" / wb_filename
    traefik_dir = repo_root / "third_party" / "traefik"
    subpkg_rel = subpkg.removeprefix("./")
    wb_dst = traefik_dir / subpkg_rel / wb_filename

    if not wb_src.is_file() or not (traefik_dir / "go.mod").is_file():
        print(f"MISSING_HARNESS_OR_UPSTREAM: wb={wb_src.exists()} traefik={traefik_dir.exists()}", file=sys.stderr)
        return 2

    shutil.copy2(wb_src, wb_dst)
    try:
        env = os.environ.copy()
        env["CGO_ENABLED"] = "0"
        env["GOTOOLCHAIN"] = "local"
        env["GOPROXY"] = "off"
        env["CUDA_VISIBLE_DEVICES"] = "-1"
        env["HIPPO_TELEMETRY"] = "0"
        env["CONNECTOME_DISABLE_LEDGER"] = "1"
        env["PYTHONUTF8"] = "1"
        env["TRAEFIK_CODECERT_VECTORS_PATH"] = str(repo_root / "artifacts" / "golden_vectors.json")

        cmd = ["go", "test", "-v", "-count=1", subpkg, "-run", f"^{test_name}$"]
        proc = subprocess.run(cmd, cwd=str(traefik_dir), env=env, capture_output=True, text=True)
    finally:
        wb_dst.unlink(missing_ok=True)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")

    # Guard against compile-error mirage: a build failure must NEVER emit a WITNESS_* token.
    if "[build failed]" in combined or "[setup failed]" in combined:
        print("COMPILE_ERROR_NOT_WITNESS", file=sys.stderr)
        for line in combined.splitlines():
            if "WITNESS_" not in line:
                print(line, file=sys.stderr)
        return 1

    if proc.stdout:
        sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)

    if proc.returncode == 0:
        return 0

    if expected_token and expected_token not in combined:
        print(f"MISSING_EXPECTED_TOKEN: {expected_token}", file=sys.stderr)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
