package fast

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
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

func ccFastStrSlice(v any) []string {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, x := range raw {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func TestCodeCert_T08(t *testing.T) {
	vecs := ccLoadVectors(t, "T08")
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer backend.Close()
	target, _ := url.Parse(backend.URL)

	var xs, ys []string
	mismatches := 0

	for _, v := range vecs {
		authSchemes := ccFastStrSlice(v.Params["auth_schemes"])
		proxySchemes := ccFastStrSlice(v.Params["proxy_auth_schemes"])
		wantStuck := v.Expected["stuck_to_dedicated"].(bool)
		wantSharedCount := int(v.Expected["shared_idle_count"].(float64))

		pool := newConnPool(4, 30*time.Second, 5*time.Second, func() (net.Conn, error) {
			return net.DialTimeout("tcp", target.Host, 2*time.Second)
		})
		defer pool.Close()

		rp, err := NewReverseProxy(target, nil, false, false, false, pool)
		if err != nil {
			t.Fatalf("NewReverseProxy: %v", err)
		}

		ctx := AddConnPoolsOnContext(context.Background())
		req := httptest.NewRequest(http.MethodGet, "http://example.test/api", nil).WithContext(ctx)
		for _, sc := range authSchemes {
			if sc != "none" {
				req.Header.Add("Authorization", sc+" tok")
			}
		}
		for _, sc := range proxySchemes {
			if sc != "none" {
				req.Header.Add("Proxy-Authorization", sc+" tok")
			}
		}
		rw := httptest.NewRecorder()
		rp.ServeHTTP(rw, req)
		if rw.Code != http.StatusOK {
			t.Fatalf("WITNESS_T08_FASTPROXY_NTLM_POOL_LEAK: %s status=%d", v.VectorID, rw.Code)
		}

		sticky := ctx.Value(connPoolsKey).(*stickyConnPools)
		gotStuck := sticky.get(pool) != nil
		gotSharedIdle := len(pool.idleConns)

		if gotStuck != wantStuck || gotSharedIdle != wantSharedCount {
			mismatches++
			t.Fatalf("WITNESS_T08_FASTPROXY_NTLM_POOL_LEAK: %s gotStuck=%v (want %v) sharedIdle=%d (want %d)",
				v.VectorID, gotStuck, wantStuck, gotSharedIdle, wantSharedCount)
		}
		if wantStuck {
			xs = append(xs, "1")
			ys = append(ys, "1")
		} else {
			xs = append(xs, "0")
			ys = append(ys, "0")
		}
	}
	t.Logf("CODECERT_PARITY_T08 checked=%d mismatches=%d xs=%s ys=%s", len(vecs), mismatches, ccJoinBits(xs), ccJoinBits(ys))
}
