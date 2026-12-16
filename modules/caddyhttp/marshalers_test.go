package caddyhttp

import (
	"crypto/tls"
	"testing"

	"go.uber.org/zap/zapcore"
)

func TestLoggableTLSConnStateMarshalLogObject(t *testing.T) {
	tests := []struct {
		name                string
		state               LoggableTLSConnState
		wantVersionName     string
		wantCipherSuiteName string
		wantCurve           uint16
		wantCurveName       string
	}{
		{
			name: "TLS 1.3 with hybrid PQC",
			state: LoggableTLSConnState{
				Version:     tls.VersionTLS13,
				CipherSuite: tls.TLS_AES_256_GCM_SHA384,
				CurveID:     tls.X25519MLKEM768,
			},
			wantVersionName:     "TLS 1.3",
			wantCipherSuiteName: "TLS_AES_256_GCM_SHA384",
			wantCurve:           4588,
			wantCurveName:       "X25519MLKEM768",
		}, {
			name: "TLS 1.2 with X25519",
			state: LoggableTLSConnState{
				Version:     tls.VersionTLS12,
				CipherSuite: tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				CurveID:     tls.X25519,
			},
			wantVersionName:     "TLS 1.2",
			wantCipherSuiteName: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
			wantCurve:           29,
			wantCurveName:       "X25519",
		}, {
			name:                "Zero TLS connection state",
			state:               LoggableTLSConnState{},
			wantVersionName:     "0x0000",
			wantCipherSuiteName: "0x0000",
			wantCurve:           0,
			wantCurveName:       "CurveID(0)",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			enc := zapcore.NewMapObjectEncoder()
			if err := tc.state.MarshalLogObject(enc); err != nil {
				t.Fatal(err)
			}

			if got := enc.Fields["version_name"]; got != tc.wantVersionName {
				t.Errorf("version_name: got %v, want %v", got, tc.wantVersionName)
			}
			if got := enc.Fields["cipher_suite_name"]; got != tc.wantCipherSuiteName {
				t.Errorf("cipher_suite_name: got %v, want %v", got, tc.wantCipherSuiteName)
			}
			if got := enc.Fields["curve"]; got != tc.wantCurve {
				t.Errorf("curve: got %v, want %v", got, tc.wantCurve)
			}
			if got := enc.Fields["curve_name"]; got != tc.wantCurveName {
				t.Errorf("curve_name: got %v, want %v", got, tc.wantCurveName)
			}
		})
	}
}
