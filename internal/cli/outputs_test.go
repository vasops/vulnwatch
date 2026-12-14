package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An output whose credential env var is unset fails in buildOutputs, before
// the run starts: a misconfigured sink must not be discovered after a full
// collect, and the message names the env var to set.
func TestRunOutputMissingCredentialEnvFailsAtStartup(t *testing.T) {
	tests := []struct {
		output  string
		config  string
		wantEnv string
	}{
		{"webhook", "outputs:\n  webhook:\n    url_env: WEBHOOK_URL\n", "WEBHOOK_URL"},
		{"teams", "outputs:\n  teams:\n    url_env: TEAMS_URL\n", "TEAMS_URL"},
		{"pagerduty", "outputs:\n  pagerduty:\n    routing_key_env: PAGERDUTY_ROUTING_KEY\n", "PAGERDUTY_ROUTING_KEY"},
	}
	for _, tt := range tests {
		t.Run(tt.output, func(t *testing.T) {
			dir := t.TempDir()
			stack := filepath.Join(dir, "stack.yaml")
			if err := os.WriteFile(stack, []byte("products:\n  keycloak: '26.x'\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			appCfg := filepath.Join(dir, "app.yaml")
			if err := os.WriteFile(appCfg, []byte(tt.config), 0o600); err != nil {
				t.Fatal(err)
			}
			_, errOut, code := run(t, nil, "run", "--config", stack,
				"--app-config", "../../defaults/config.yaml", "--app-config", appCfg, "--output", tt.output, "--dry-run")
			if code == 0 || !strings.Contains(errOut, tt.wantEnv) {
				t.Fatalf("exit %d: %s", code, errOut)
			}
		})
	}
}

// A boolean env var with an unrecognised value fails the command instead of
// silently reading as false: VULNWATCH_NO_DEFAULTS decides whether the
// built-in catalog is in play at all, so a typo must not change what is
// scanned without saying so.
func TestBadBooleanEnvVarFailsTheCommand(t *testing.T) {
	tests := []struct {
		value   string
		wantErr bool
	}{
		{"true", false},
		{"1", false},
		{"yes", false},
		{"on", false},
		{"false", false},
		{"off", false},
		{"", false},
		{"enabled", true},
		{"TRUE!", true},
		{"2", true},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			_, errOut, code := run(t, map[string]string{envNoDefaults: tt.value}, "version")
			if (code != 0) != tt.wantErr {
				t.Fatalf("exit %d: %s", code, errOut)
			}
			if tt.wantErr && !strings.Contains(errOut, envNoDefaults) {
				t.Errorf("the error must name the env var: %s", errOut)
			}
		})
	}
}
