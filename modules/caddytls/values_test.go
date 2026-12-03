package caddytls

import "testing"

// TestSupportedCurves checks that every curve name maps to the key exchange
// crypto/tls knows by that name, so a wrong constant fails here rather than
// in a handshake that silently never offers the group.
func TestSupportedCurves(t *testing.T) {
	want := map[string]string{
		"x25519mlkem768":     "X25519MLKEM768",
		"secp256r1mlkem768":  "SecP256r1MLKEM768",
		"secp384r1mlkem1024": "SecP384r1MLKEM1024",
		"x25519":             "X25519",
		"secp256r1":          "CurveP256",
		"secp384r1":          "CurveP384",
		"secp521r1":          "CurveP521",
	}
	if len(SupportedCurves) != len(want) {
		t.Errorf("SupportedCurves has %d entries, want %d", len(SupportedCurves), len(want))
	}
	for name, curveName := range want {
		id, ok := SupportedCurves[name]
		if !ok {
			t.Errorf("curve %q is not supported", name)
			continue
		}
		if got := id.String(); got != curveName {
			t.Errorf("curve %q maps to %s, want %s", name, got, curveName)
		}
	}
}
