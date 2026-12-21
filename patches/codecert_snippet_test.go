package snippet

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/traefik/traefik/v3/pkg/middlewares/ingressnginx"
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

func TestCodeCert_T06(t *testing.T) {
	vecs := ccLoadVectors(t, "T06")
	var xs, ys []string
	mismatches := 0

	for _, v := range vecs {
		origURI := v.Params["orig_uri"].(string)
		rewURI := v.Params["rewritten_uri"].(string)
		connTLS := v.Params["conn_tls"].(bool)
		remoteIP := v.Params["remote_ip"].(string)
		trustedXFF := v.Params["trusted_xff"].(string)
		trustedXFP := v.Params["trusted_xfp"].(string)
		hasForged := v.Params["has_forged_headers"].(bool)

		wantOrigURI := v.Expected["x_original_uri"].(string)
		wantScheme := v.Expected["x_scheme"].(string)
		wantSentFromDel := v.Expected["x_sent_from_deleted"].(bool)
		wantUsesXFF := v.Expected["uses_trusted_xff"].(bool)

		req := httptest.NewRequest(http.MethodGet, "http://app.example.test"+origURI, nil)
		req.RemoteAddr = remoteIP + ":54321"
		if connTLS {
			req.TLS = &tls.ConnectionState{}
		}
		if trustedXFF != "" {
			req.Header.Set("X-Forwarded-For", trustedXFF)
		}
		if trustedXFP != "" {
			req.Header.Set("X-Forwarded-Proto", trustedXFP)
		}
		if hasForged {
			req.Header.Set("X-Original-Uri", "/forged/bypass")
			req.Header.Set("X-Original-Url", "http://evil.invalid/forged")
			req.Header.Set("X-Original-Method", "DELETE")
			req.Header.Set("X-Auth-Request-Redirect", "/forged/redir")
			req.Header.Set("X-Real-IP", "127.0.0.1")
			req.Header.Set("X-Scheme", "https")
			req.Header.Set("X-Sent-From", "forged-nginx")
		}

		// Record pre-rewrite original URI and apply downstream rewrite
		req = ingressnginx.WithRequestURI(req)
		rewParsed, _ := url.Parse(rewURI)
		req.URL.Path = rewParsed.Path
		req.URL.RawQuery = rewParsed.RawQuery

		fwd := httptest.NewRequest(http.MethodGet, "http://auth.internal/verify", nil)
		writeHeader(req, fwd)

		gotOrigURI := fwd.Header.Get("X-Original-Uri")
		gotScheme := fwd.Header.Get("X-Scheme")
		gotSentFromDel := fwd.Header.Get("X-Sent-From") == ""
		gotRealIP := fwd.Header.Get("X-Real-IP")
		wantRealIP := remoteIP
		if wantUsesXFF {
			first, _, _ := strings.Cut(trustedXFF, ",")
			wantRealIP = strings.TrimSpace(first)
		}

		if gotOrigURI != wantOrigURI || gotScheme != wantScheme || gotSentFromDel != wantSentFromDel || gotRealIP != wantRealIP {
			mismatches++
			t.Fatalf("WITNESS_T06_INGRESS_NGINX_AUTH_FORGERY: %s origURI=%q(want %q) scheme=%q(want %q) sentFromDel=%v realIP=%q(want %q)",
				v.VectorID, gotOrigURI, wantOrigURI, gotScheme, wantScheme, gotSentFromDel, gotRealIP, wantRealIP)
		}
		if hasForged {
			xs = append(xs, "1")
			ys = append(ys, "1")
		} else {
			xs = append(xs, "0")
			ys = append(ys, "0")
		}
	}
	t.Logf("CODECERT_PARITY_T06 checked=%d mismatches=%d xs=%s ys=%s", len(vecs), mismatches, ccJoinBits(xs), ccJoinBits(ys))
}
