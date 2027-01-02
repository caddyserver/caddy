package acmeserver

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/caddyserver/caddy/v2"
	_ "github.com/caddyserver/caddy/v2/modules/filestorage"
)

func TestHandler_warnIfPolicyAllowsAll(t *testing.T) {
	tests := []struct {
		name              string
		policy            *Policy
		wantWarns         int
		wantAllowWildcard bool
	}{
		{
			name:              "warns when policy is nil",
			policy:            nil,
			wantWarns:         1,
			wantAllowWildcard: false,
		},
		{
			name:              "warns when allow/deny rules are empty",
			policy:            &Policy{},
			wantWarns:         1,
			wantAllowWildcard: false,
		},
		{
			name: "warns when only allow_wildcard_names is true",
			policy: &Policy{
				AllowWildcardNames: true,
			},
			wantWarns:         1,
			wantAllowWildcard: true,
		},
		{
			name: "does not warn when allow rules are configured",
			policy: &Policy{
				Allow: &RuleSet{
					Domains: []string{"example.com"},
				},
			},
			wantWarns:         0,
			wantAllowWildcard: false,
		},
		{
			name: "does not warn when deny rules are configured",
			policy: &Policy{
				Deny: &RuleSet{
					Domains: []string{"bad.example.com"},
				},
			},
			wantWarns:         0,
			wantAllowWildcard: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			core, logs := observer.New(zap.WarnLevel)
			ash := &Handler{
				CA:     "local",
				Policy: tt.policy,
				logger: zap.New(core),
			}

			ash.warnIfPolicyAllowsAll()
			if logs.Len() != tt.wantWarns {
				t.Fatalf("expected %d warning logs, got %d", tt.wantWarns, logs.Len())
			}

			if tt.wantWarns == 0 {
				return
			}

			entry := logs.All()[0]
			if entry.Level != zap.WarnLevel {
				t.Fatalf("expected warn level, got %v", entry.Level)
			}
			if !strings.Contains(entry.Message, "policy has no allow/deny rules") {
				t.Fatalf("unexpected log message: %q", entry.Message)
			}
			ctx := entry.ContextMap()
			if ctx["ca"] != "local" {
				t.Fatalf("expected ca=local, got %v", ctx["ca"])
			}
			if ctx["allow_wildcard_names"] != tt.wantAllowWildcard {
				t.Fatalf("expected allow_wildcard_names=%v, got %v", tt.wantAllowWildcard, ctx["allow_wildcard_names"])
			}
		})
	}
}

func TestHandler_openDatabaseLocked(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping: bbolt waits 5s for the lock")
	}

	dataDir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", dataDir)

	ash := Handler{CA: "locked-db-test", logger: zap.NewNop()}
	key := ash.getDatabaseKey()

	dbFolder := filepath.Join(dataDir, "caddy", "acme_server", key)
	if err := os.MkdirAll(dbFolder, 0o755); err != nil {
		t.Fatalf("making database folder: %v", err)
	}
	dbPath := filepath.Join(dbFolder, "db")

	// hold the lock like a running Caddy instance would
	locked, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("opening database: %v", err)
	}
	defer locked.Close()

	_, err = ash.openDatabase()
	if err == nil {
		t.Fatal("expected an error opening a locked database, got none")
	}
	if !errors.Is(err, bolterrors.ErrTimeout) {
		t.Errorf("expected error to wrap bolterrors.ErrTimeout, got: %v", err)
	}
	if !strings.Contains(err.Error(), "already locked") {
		t.Errorf("expected error to explain the lock, got: %v", err)
	}
	if _, err := databasePool.Delete(key); err != nil {
		t.Errorf("cleaning up database pool: %v", err)
	}
}

func TestDatabaseStaysOpenForRequests(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", dataDir)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	load := func(handler string) error {
		return caddy.Load(fmt.Appendf(nil, `{
			"admin": {"disabled": true},
			"storage": {"module": "file_system", "root": %q},
			"apps": {
				"http": {"servers": {"srv": {
					"listen": [%q],
					"automatic_https": {"disable": true},
					"routes": [{"handle": [%s]}]
				}}},
				"pki": {"certificate_authorities": {"local": {"install_trust": false}}}
			}
		}`, dataDir, addr, handler), true)
	}
	if err := load(`{"handler": "acme_server"}`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })

	// a config that fails to load must not close the database of the current one
	if err := load(`{"handler": "acme_server", "lifetime": "99999h"}`); err == nil {
		t.Fatal("expected an error because of the lifetime")
	}
	resp, err := http.Head("http://" + addr + "/acme/local/new-nonce")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("after a failed reload: got status %d, want 200", resp.StatusCode)
	}

	// neither must a reload without the ACME server, as long as it has requests
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg": "ES256", "nonce": "unknown", "kid": "x", "url": "x"}`))
	body := fmt.Sprintf(`{"protected": %q, "payload": "", "signature": "AA"}`, header)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "POST /acme/local/new-account HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\n"+
		"Content-Type: application/jose+json\r\nContent-Length: %d\r\n\r\n", len(body))
	rd := bufio.NewReader(conn)
	if line, err := rd.ReadString('\n'); err != nil || !strings.Contains(line, "100 Continue") {
		t.Fatalf("handler did not read the body: %q (error: %v)", line, err)
	}
	_, _ = rd.ReadString('\n')
	if err := load(`{"handler": "static_response"}`); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, body)
	resp, err = http.ReadResponse(rd, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(got), "badNonce") {
		t.Errorf("during a reload: got status %d and %s, want 400 and badNonce", resp.StatusCode, got)
	}

	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, open := databasePool.References("local"); !open {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("database is still open after the last request")
		}
	}
}
