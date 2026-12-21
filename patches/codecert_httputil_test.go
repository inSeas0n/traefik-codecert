package httputil

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	stdhttputil "net/http/httputil"
	"net/url"
	"os"
	"strings"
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

func ccStrSlice(v any) []string {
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

func TestCodeCert_T05(t *testing.T) {
	vecs := ccLoadVectors(t, "T05")
	target, _ := url.Parse("http://backend.internal:8080")
	rewrite := rewriteRequestBuilder(target, false, false)
	var xs, ys []string
	mismatches := 0

	for _, v := range vecs {
		names := ccStrSlice(v.Params["trailer_names"])
		vals := ccStrSlice(v.Params["trailer_values"])
		wantStripped := v.Expected["all_values_stripped"].(bool)
		wantNames := int(v.Expected["declared_name_count"].(float64))

		inReq := httptest.NewRequest(http.MethodPost, "http://frontend.test/submit", nil)
		outReq := inReq.Clone(inReq.Context())
		outReq.Trailer = make(http.Header)
		for i, name := range names {
			if i < len(vals) && vals[i] != "" {
				outReq.Trailer.Set(name, vals[i])
			} else {
				outReq.Trailer[http.CanonicalHeaderKey(name)] = nil
			}
		}
		pr := &stdhttputil.ProxyRequest{In: inReq, Out: outReq}
		rewrite(pr)

		gotStripped := true
		for _, vs := range pr.Out.Trailer {
			if len(vs) > 0 {
				gotStripped = false
			}
		}
		gotNames := len(pr.Out.Trailer)
		if gotStripped != wantStripped || gotNames != wantNames {
			mismatches++
			t.Fatalf("WITNESS_T05_REQUEST_TRAILER_SMUGGLING: %s stripped=%v (want %v) names=%d (want %d) outTrailer=%v",
				v.VectorID, gotStripped, wantStripped, gotNames, wantNames, pr.Out.Trailer)
		}
		if v.Kind == "reject" {
			xs = append(xs, "1")
			ys = append(ys, "1")
		} else {
			xs = append(xs, "0")
			ys = append(ys, "0")
		}
	}
	t.Logf("CODECERT_PARITY_T05 checked=%d mismatches=%d xs=%s ys=%s", len(vecs), mismatches, ccJoinBits(xs), ccJoinBits(ys))
}
