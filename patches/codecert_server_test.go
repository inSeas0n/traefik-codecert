package server

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/traefik/traefik/v3/pkg/config/dynamic"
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

func TestCodeCert_T02(t *testing.T) {
	vecs := ccLoadVectors(t, "T02")
	var xs, ys []string
	mismatches := 0

	for _, v := range vecs {
		initOpt := int(v.Params["init_opt"].(float64))
		mutOpt := int(v.Params["mut_opt"].(float64))
		initOptName := fmt.Sprintf("opt-%d", initOpt)
		mutOptName := fmt.Sprintf("opt-%d", mutOpt)

		cfg := dynamic.Configuration{
			HTTP: &dynamic.HTTPConfiguration{
				Models: map[string]*dynamic.Model{
					"websecure@internal": {
						TLS: &dynamic.RouterTLSConfig{Options: initOptName},
					},
				},
				Routers: map[string]*dynamic.Router{
					"r1": {EntryPoints: []string{"websecure"}, Rule: "Host(`a.example.com`)"},
					"r2": {EntryPoints: []string{"websecure"}, Rule: "Host(`b.example.com`)"},
				},
			},
		}

		out := applyModel(cfg)
		r1 := out.HTTP.Routers["r1"]
		r2 := out.HTTP.Routers["r2"]
		if r1 == nil || r2 == nil || r1.TLS == nil || r2.TLS == nil {
			t.Fatalf("WITNESS_T02_EP_TLS_OPTIONS_ALIASING: %s missing router TLS after applyModel", v.VectorID)
		}

		// Simulate TLS options resolution mutating router r2 in place
		r2.TLS.Options = mutOptName
		r2.TLS.ResolvedOptions = mutOptName

		gotPreserved := r1.TLS.Options == initOptName && r1.TLS != r2.TLS
		if !gotPreserved {
			mismatches++
			t.Fatalf("WITNESS_T02_EP_TLS_OPTIONS_ALIASING: %s r1.TLS aliased to r2.TLS (r1=%q want=%q ptrEq=%v)",
				v.VectorID, r1.TLS.Options, initOptName, r1.TLS == r2.TLS)
		}
		if initOpt != mutOpt {
			xs = append(xs, "1")
			ys = append(ys, "1")
		} else {
			xs = append(xs, "0")
			ys = append(ys, "0")
		}
	}
	t.Logf("CODECERT_PARITY_T02 checked=%d mismatches=%d xs=%s ys=%s", len(vecs), mismatches, ccJoinBits(xs), ccJoinBits(ys))
}

func TestCodeCert_T03(t *testing.T) {
	vecs := ccLoadVectors(t, "T03")
	var xs, ys []string
	mismatches := 0

	for _, v := range vecs {
		h1 := v.Params["host1"].(string)
		h2 := v.Params["host2"].(string)
		o1 := fmt.Sprintf("tls-opt-%d", int(v.Params["opt1"].(float64)))
		o2 := fmt.Sprintf("tls-opt-%d", int(v.Params["opt2"].(float64)))
		wantConflict := v.Expected["conflict"].(bool)

		routers := map[string]*dynamic.Router{
			"r1": {
				Rule: fmt.Sprintf("Host(`%s`)", h1),
				TLS:  &dynamic.RouterTLSConfig{ResolvedOptions: o1},
			},
			"r2": {
				Rule: fmt.Sprintf("Host(`%s`)", h2),
				TLS:  &dynamic.RouterTLSConfig{ResolvedOptions: o2},
			},
		}

		conflicting := findConflictingRouters("websecure", routers, true)
		gotConflict := len(conflicting) > 0
		if gotConflict != wantConflict {
			mismatches++
			t.Fatalf("WITNESS_T03_FQDN_TRAILING_DOT_CONFLICT: %s h1=%q(%s) h2=%q(%s) gotConflict=%v want=%v",
				v.VectorID, h1, o1, h2, o2, gotConflict, wantConflict)
		}
		if wantConflict {
			xs = append(xs, "1")
			ys = append(ys, "1")
		} else {
			xs = append(xs, "0")
			ys = append(ys, "0")
		}
	}
	t.Logf("CODECERT_PARITY_T03 checked=%d mismatches=%d xs=%s ys=%s", len(vecs), mismatches, ccJoinBits(xs), ccJoinBits(ys))
}
