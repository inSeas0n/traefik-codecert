package kerberos

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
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

type ccRTFunc func(*http.Request) (*http.Response, error)

func (f ccRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func ccKerberosStrSlice(v any) []string {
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

func TestCodeCert_T07(t *testing.T) {
	vecs := ccLoadVectors(t, "T07")
	var xs, ys []string
	mismatches := 0

	for _, v := range vecs {
		hasCtx := v.Params["has_conn_ctx"].(bool)
		alreadyStuck := v.Params["already_stuck"].(bool)
		authSchemes := ccKerberosStrSlice(v.Params["auth_schemes"])
		proxySchemes := ccKerberosStrSlice(v.Params["proxy_auth_schemes"])
		wantDed := v.Expected["uses_dedicated"].(bool)

		var sharedHits, dedHits atomic.Int32
		sharedRT := ccRTFunc(func(r *http.Request) (*http.Response, error) {
			sharedHits.Add(1)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
		})
		newDed := func() http.RoundTripper {
			return ccRTFunc(func(r *http.Request) (*http.Response, error) {
				dedHits.Add(1)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
			})
		}

		krt := NewRoundTripper(sharedRT, newDed)
		ctx := context.Background()
		if hasCtx {
			ctx = AddTransportOnContext(ctx)
		}
		if alreadyStuck {
			seed := httptest.NewRequest(http.MethodGet, "http://backend/", nil).WithContext(ctx)
			seed.Header.Set("Authorization", "NTLM seed-token")
			_, _ = krt.RoundTrip(seed)
			sharedHits.Store(0)
			dedHits.Store(0)
		}

		req := httptest.NewRequest(http.MethodGet, "http://backend/", nil).WithContext(ctx)
		for _, sc := range authSchemes {
			if sc != "none" {
				req.Header.Add("Authorization", sc+" cred")
			}
		}
		for _, sc := range proxySchemes {
			if sc != "none" {
				req.Header.Add("Proxy-Authorization", sc+" cred")
			}
		}
		if _, err := krt.RoundTrip(req); err != nil {
			t.Fatalf("WITNESS_T07_KERBEROS_PROXY_AUTH_POOL: %s RoundTrip err=%v", v.VectorID, err)
		}
		gotDed := dedHits.Load() > 0 && sharedHits.Load() == 0
		if gotDed != wantDed {
			mismatches++
			t.Fatalf("WITNESS_T07_KERBEROS_PROXY_AUTH_POOL: %s gotDed=%v want=%v (shared=%d ded=%d)",
				v.VectorID, gotDed, wantDed, sharedHits.Load(), dedHits.Load())
		}
		if wantDed {
			xs = append(xs, "1")
			ys = append(ys, "1")
		} else {
			xs = append(xs, "0")
			ys = append(ys, "0")
		}
	}
	t.Logf("CODECERT_PARITY_T07 checked=%d mismatches=%d xs=%s ys=%s", len(vecs), mismatches, ccJoinBits(xs), ccJoinBits(ys))
}
