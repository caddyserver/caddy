package caddytls

import (
	"crypto/tls"
	"testing"
)

// The P-384 + ML-KEM-1024 hybrid (RFC 10024) must be selectable by name in the
// Caddyfile curves directive.
func TestSupportedCurvesSecP384MLKEM1024(t *testing.T) {
	got, ok := SupportedCurves["secp384r1mlkem1024"]
	if !ok {
		t.Fatal(`SupportedCurves lacks "secp384r1mlkem1024"`)
	}
	if got != tls.SecP384r1MLKEM1024 {
		t.Fatalf("secp384r1mlkem1024 maps to %v, want tls.SecP384r1MLKEM1024", got)
	}
}
