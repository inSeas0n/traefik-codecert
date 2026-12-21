package crd

import (
	"context"
	"encoding/json"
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

func TestCodeCert_T12(t *testing.T) {
	vecs := ccLoadVectors(t, "T12")
	var xs, ys []string
	mismatches := 0

	for _, v := range vecs {
		mode := v.Params["config_mode"].(string)
		ns := v.Params["namespace"].(string)
		wantAllowed := v.Expected["allowed"].(bool)

		var allowPtr *[]string
		switch {
		case mode == "unset":
			allowPtr = nil
		case mode == "empty":
			empty := []string{}
			allowPtr = &empty
		case strings.HasPrefix(mode, "list:"):
			list := strings.Split(strings.TrimPrefix(mode, "list:"), ",")
			allowPtr = &list
		default:
			t.Fatalf("unknown config_mode %q", mode)
		}

		gotAllowed := isCrossProviderNamespaceAllowed(allowPtr, ns)
		// Also exercise live resolveReference with a cross-provider reference ("svc@file")
		_, refErr := resolveReference(context.Background(), ns, "", "svc@file", allowPtr, false, nameBuilder{})
		gotRefAllowed := refErr == nil

		if gotAllowed != wantAllowed || gotRefAllowed != wantAllowed {
			mismatches++
			t.Fatalf("WITNESS_T12_K8S_CROSS_PROVIDER_NS: %s mode=%q ns=%q gotAllowed=%v gotRefAllowed=%v want=%v",
				v.VectorID, mode, ns, gotAllowed, gotRefAllowed, wantAllowed)
		}
		if wantAllowed {
			xs = append(xs, "1")
			ys = append(ys, "1")
		} else {
			xs = append(xs, "0")
			ys = append(ys, "0")
		}
	}
	t.Logf("CODECERT_PARITY_T12 checked=%d mismatches=%d xs=%s ys=%s", len(vecs), mismatches, ccJoinBits(xs), ccJoinBits(ys))
}
