//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// curlRecorder is a curl that writes its arguments, one per line, to
// REEVE_TEST_CURL_LOG and answers an HTTP error: enough to see the URL the
// script goes to first, which is the manifest's.
func curlRecorder(t *testing.T) (dir, log string) {
	t.Helper()
	dir = t.TempDir()
	log = filepath.Join(t.TempDir(), "curl.log")
	stub := filepath.Join(dir, "curl")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$REEVE_TEST_CURL_LOG\"\nexit 22\n"
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, log
}

// With no REEVE_MANIFEST_URL the script goes to the GitHub release's own
// manifest: the latest release's download URL, or the tag's download URL
// when a version is asked for. (The first public run built
// releases/download/latest/download/ and failed.)
func TestInstallScriptDefaultManifestURL(t *testing.T) {
	const base = "https://github.com/EdwardShen125/reeve/releases"
	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
		want string
	}{
		{"latest", nil, nil, base + "/latest/download/manifest.json"},
		{"--version", []string{"--version", "v0.9.0"}, nil, base + "/download/v0.9.0/manifest.json"},
		{"REEVE_VERSION", nil, map[string]string{"REEVE_VERSION": "0.9.0"}, base + "/download/v0.9.0/manifest.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newInstallRelease(t, installStub)
			overrides := map[string]string{"REEVE_MANIFEST_URL": ""}
			for k, v := range tc.env {
				overrides[k] = v
			}
			curlDir, logPath := curlRecorder(t)
			overrides["REEVE_TEST_CURL_LOG"] = logPath
			path := curlDir + string(os.PathListSeparator) + toolPath(t)
			out, code := runInstall(t, path, filepath.Join(t.TempDir(), "bin"), r, overrides, tc.args...)
			if code != 1 {
				t.Fatalf("exit %d, want 1:\n%s", code, out)
			}
			log, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatalf("curl was not called:\n%s", out)
			}
			if got := lastLine(string(log)); got != tc.want {
				t.Fatalf("curl went to %q, want %q", got, tc.want)
			}
		})
	}
}
