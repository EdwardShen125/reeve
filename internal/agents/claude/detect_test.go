package claude

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/agents"
)

// probeEnv is the environment a test hands Detect: the process's own
// without any credential variable, plus the extra entries. The developer's
// shell may hold one; the vendor's status must not read it.
func probeEnv(t *testing.T, extra map[string]string) agents.Env {
	t.Helper()
	env := agents.Env{}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "ANTHROPIC_BASE_URL":
			continue
		}
		env[k] = v
	}
	for k, v := range extra {
		env[k] = v
	}
	return env
}

// The vendor's own status command already knows an API key, an auth token
// for a gateway, or a cloud provider in the environment is a login. It
// only answers that when it runs in the environment a delegate run would
// get — the profile's env and the held secrets included — which is what
// Detect hands it.
func TestDetectAsksTheVendorInTheDelegateEnvironment(t *testing.T) {
	_ = stubbed(t, "")
	t.Setenv("REEVE_CLAUDE_STUB_AUTH_ENV", "1")

	st, err := (Adapter{}).Detect(context.Background(), probeEnv(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !st.Installed || st.Auth != agents.AuthLoginRequired || st.Provider != "firstParty" || st.EnvKey != "" {
		t.Fatalf("nothing in the environment: %+v", st)
	}

	st, err = (Adapter{}).Detect(context.Background(), probeEnv(t, map[string]string{"ANTHROPIC_API_KEY": "probe"}))
	if err != nil {
		t.Fatal(err)
	}
	// ViaLogin is false: the vendor's login is not the way in here, which
	// is what agent.login reads to refuse.
	if st.Auth != agents.AuthReady || st.EnvKey != "ANTHROPIC_API_KEY" || !strings.Contains(st.Detail, "api_key") || st.Provider != "firstParty" || st.ViaLogin {
		t.Fatalf("API key from a profile or a held secret: %+v", st)
	}

	// A gateway token is reported by the vendor as oauth_token; the
	// variable it came from is what a held secret would be named.
	st, err = (Adapter{}).Detect(context.Background(), probeEnv(t, map[string]string{"ANTHROPIC_AUTH_TOKEN": "probe", "ANTHROPIC_BASE_URL": "https://example.invalid"}))
	if err != nil {
		t.Fatal(err)
	}
	if st.Auth != agents.AuthReady || st.EnvKey != "ANTHROPIC_AUTH_TOKEN" {
		t.Fatalf("gateway token: %+v", st)
	}

	st, err = (Adapter{}).Detect(context.Background(), probeEnv(t, map[string]string{"CLAUDE_CODE_USE_BEDROCK": "1"}))
	if err != nil {
		t.Fatal(err)
	}
	if st.Auth != agents.AuthReady || st.Provider != "bedrock" || st.EnvKey != "" || st.ViaLogin {
		t.Fatalf("bedrock: %+v", st)
	}
}

// Keys are the three variables the vendor reads a credential from, so a
// held secret under any of them is passed without a profile naming it.
func TestKeysAreTheCredentialVariables(t *testing.T) {
	want := "ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN CLAUDE_CODE_OAUTH_TOKEN"
	if got := (Adapter{}).Keys(probeEnv(t, nil)); strings.Join(got, " ") != want {
		t.Fatalf("Keys = %v, want %s", got, want)
	}
}
