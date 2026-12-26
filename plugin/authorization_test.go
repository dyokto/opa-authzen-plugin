package plugin

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/logging"
	"github.com/open-policy-agent/opa/v1/runtime"
	"github.com/open-policy-agent/opa/v1/server"
)

// OPA's authorizer answers 401 before any AuthZEN handler runs, so this goes
// through a real OPA server instead of httptest.NewRecorder.
func TestUnauthorizedResponseEchoesXRequestID(t *testing.T) {
	policy := filepath.Join(t.TempDir(), "authz.rego")
	if err := os.WriteFile(policy, []byte("package system.authz\n\ndefault allow := false\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	runtime.RegisterPlugin(PluginName, Factory{})
	params := runtime.NewParams()
	params.Addrs = &[]string{"127.0.0.1:0"}
	params.Authorization = server.AuthorizationBasic
	params.ConfigOverrides = []string{"plugins.authzen.path=authzen"}
	params.Logger = logging.NewNoOpLogger()
	params.Paths = []string{policy}

	ctx, cancel := context.WithCancel(context.Background())
	rt, err := runtime.NewRuntime(ctx, params)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = rt.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	deadline := time.Now().Add(10 * time.Second)
	for len(rt.Addrs()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("OPA server did not start listening")
		}
		time.Sleep(10 * time.Millisecond)
	}
	base := "http://" + rt.Addrs()[0]

	tests := []struct {
		method, path, want string
	}{
		{http.MethodPost, "/access/v1/evaluation", "req-1"},
		{http.MethodPost, "/access/v1/evaluations", "req-1"},
		{http.MethodPost, "/access/v1/search/subject", "req-1"},
		{http.MethodGet, "/.well-known/authzen-configuration", "req-1"},
		{http.MethodGet, "/v1/data", ""}, // not an AuthZEN endpoint
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			req, err := http.NewRequestWithContext(ctx, tc.method, base+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Request-ID", "req-1")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close() //nolint:errcheck
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("expected 401, got %d", resp.StatusCode)
			}
			if got := resp.Header.Get("X-Request-ID"); got != tc.want {
				t.Fatalf("expected X-Request-ID %q, got %q", tc.want, got)
			}
		})
	}
}
