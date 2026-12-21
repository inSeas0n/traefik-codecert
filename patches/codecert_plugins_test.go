package plugins

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/rs/zerolog/log"
	"github.com/tetratelabs/wazero"
	experimentalsys "github.com/tetratelabs/wazero/experimental/sys"
)

type ccGoldenFile struct {
	TotalVectors int              `json:"total_vectors"`
	Vectors      []ccGoldenVector `json:"vectors"`
}

type ccGoldenVector struct {
	VectorID string         `json:"vector_id"`
	Advisory string         `json:"advisory"`
	Kind     string         `json:"kind"`
	Params   map[string]any `json:"params"`
	Expected map[string]any `json:"expected"`
}

func ccLoadVectors(t *testing.T, adv string) []ccGoldenVector {
	t.Helper()
	p := os.Getenv("TRAEFIK_CODECERT_VECTORS_PATH")
	if p == "" {
		t.Fatalf("TRAEFIK_CODECERT_VECTORS_PATH is not set")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read golden vectors: %v", err)
	}
	var gf ccGoldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}
	var out []ccGoldenVector
	for _, v := range gf.Vectors {
		if v.Advisory == adv {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		t.Fatalf("no vectors found for %s", adv)
	}
	return out
}

func ccJoinBits(bits []string) string {
	return strings.Join(bits, ",")
}

func TestCodeCert_T11(t *testing.T) {
	vecs := ccLoadVectors(t, "T11")
	// Build mount + outside dir inside working-tree-relative temp dir (so no Windows drive ':' breaks split on ':')
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	parentTmp, err := os.MkdirTemp(cwd, "cc_t11_*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(parentTmp)

	outside := filepath.Join(parentTmp, "outside")
	mount := filepath.Join(parentTmp, "mount")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(mount, "sub"), 0o755); err != nil {
		t.Fatalf("mkdir mount/sub: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(mount, "a", "b"), 0o755); err != nil {
		t.Fatalf("mkdir mount/a/b: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("TOP-SECRET-CONTENT"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	if err := os.WriteFile(filepath.Join(mount, "hello.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	if err := os.WriteFile(filepath.Join(mount, "sub", "data.json"), []byte("{}"), 0o600); err != nil {
		t.Fatalf("write data: %v", err)
	}
	if err := os.WriteFile(filepath.Join(mount, "a", "c.txt"), []byte("c"), 0o600); err != nil {
		t.Fatalf("write c: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(mount, "link_abs")); err != nil {
		t.Fatalf("symlink abs: %v", err)
	}
	if err := os.Symlink(filepath.Join("..", "outside"), filepath.Join(mount, "link_out")); err != nil {
		t.Fatalf("symlink rel out: %v", err)
	}
	if err := os.Symlink(filepath.Join("..", "..", "outside"), filepath.Join(mount, "sub", "link_esc")); err != nil {
		t.Fatalf("symlink nested rel out: %v", err)
	}
	if err := os.Symlink("hello.txt", filepath.Join(mount, "link_in")); err != nil {
		t.Fatalf("symlink rel in: %v", err)
	}

	relMount, err := filepath.Rel(cwd, mount)
	if err != nil {
		t.Fatalf("rel mount: %v", err)
	}
	// End-to-end live WASM middleware symlink escape test via middlewarewasm.go -> withRootMount
	builder := &wasmMiddlewareBuilder{
		path:     "./fixtures/withoutsocket/plugin.wasm",
		cache:    wazero.NewCompilationCache(),
		settings: Settings{Mounts: []string{filepath.ToSlash(relMount) + ":/data"}},
	}
	ctx := log.Logger.WithContext(t.Context())
	cfg := reflect.ValueOf(map[string]any{"file": "/data/link_abs/secret.txt"})
	m, applyCtx, err := builder.buildMiddleware(ctx, http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.WriteHeader(http.StatusTeapot)
	}), cfg, "codecert-t11")
	if err != nil {
		t.Fatalf("WITNESS_T11_WASM_MOUNT_SYMLINK_ESCAPE: buildMiddleware err=%v", err)
	}
	rw := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(applyCtx(ctx), http.MethodGet, "/", http.NoBody)
	m.ServeHTTP(rw, req)
	if rw.Code != http.StatusInternalServerError || strings.Contains(rw.Body.String(), "TOP-SECRET-CONTENT") {
		t.Fatalf("WITNESS_T11_WASM_MOUNT_SYMLINK_ESCAPE: WASM guest escaped mount via symlink! code=%d body=%q", rw.Code, rw.Body.String())
	}

	// Verify wazero rootPath semantics (strips leading '/' relative to mount root)
	rfs := &rootFS{dir: mount}
	if rf, rerrno := rfs.OpenFile("/hello.txt", experimentalsys.O_RDONLY, 0); rerrno != 0 || rf == nil {
		t.Fatalf("WITNESS_T11_WASM_MOUNT_SYMLINK_ESCAPE: wazero rootPath /hello.txt unexpectedly failed errno=%v", rerrno)
	} else {
		_ = rf.Close()
	}

	// Verify all 12 T11 golden vectors against live rootFS (os.Root)
	var xs, ys []string
	mismatches := 0
	for _, v := range vecs {
		gpath := v.Params["guest_path"].(string)
		wantConfinedOK := v.Expected["confined_ok"].(bool)
		wantSymlinkEperm := v.Expected["symlink_create_eperm"].(bool)

		gotSymlinkEperm := rfs.Symlink("hello.txt", "created_link") == experimentalsys.EPERM
		probePath := gpath
		switch gpath {
		case "sub/link_esc":
			probePath = "sub/link_esc/secret.txt"
		case "link_out":
			probePath = "link_out/secret.txt"
		case "link_abs":
			probePath = "link_abs/secret.txt"
		case "../outside.txt":
			probePath = "../outside/secret.txt"
		case "sub/../../outside.txt":
			probePath = "sub/../../outside/secret.txt"
		case "a/b/../../../escape":
			probePath = "a/b/../../../outside/secret.txt"
		}
		f, errno := rfs.OpenFile(probePath, experimentalsys.O_RDONLY, 0)
		if f != nil {
			_ = f.Close()
		}
		gotOK := errno == 0
		if gotOK != wantConfinedOK || gotSymlinkEperm != wantSymlinkEperm {
			mismatches++
			t.Fatalf("WITNESS_T11_WASM_MOUNT_SYMLINK_ESCAPE: %s path=%q gotOK=%v(want %v) errno=%v symEperm=%v",
				v.VectorID, probePath, gotOK, wantConfinedOK, errno, gotSymlinkEperm)
		}
		if wantConfinedOK {
			xs = append(xs, "1")
		} else {
			xs = append(xs, "0")
		}
		if gotOK && gotSymlinkEperm {
			ys = append(ys, "1")
		} else {
			ys = append(ys, "0")
		}
	}
	t.Logf("CODECERT_PARITY_T11 checked=%d mismatches=%d xs=%s ys=%s", len(vecs), mismatches, ccJoinBits(xs), ccJoinBits(ys))
}
