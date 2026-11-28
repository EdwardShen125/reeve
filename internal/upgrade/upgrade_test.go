package upgrade

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseManifestReadsTheReleaseManifest(t *testing.T) {
	m, err := ParseManifest(testVector(t, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "1.2.3" {
		t.Errorf("version = %q", m.Version)
	}
	if !m.PublishedAt.Equal(time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)) {
		t.Errorf("publishedAt = %v", m.PublishedAt)
	}
	if len(m.Assets) != 6 {
		t.Fatalf("assets = %d, want 6", len(m.Assets))
	}
	a := m.Assets[0]
	want := Asset{
		OS: "linux", Arch: "amd64", Name: "reeve_1.2.3_linux_amd64.tar.gz",
		URL:    "https://github.com/EdwardShen125/reeve/releases/download/v1.2.3/reeve_1.2.3_linux_amd64.tar.gz",
		SHA256: "b5dd191f3611238a174a49df5663b527467c5af6e9e1ad4adb89ed91f49dfd62", Size: 15000000,
	}
	if a != want {
		t.Errorf("asset = %+v\nwant %+v", a, want)
	}
	// The six targets the release builds, each once.
	seen := map[string]bool{}
	for _, a := range m.Assets {
		seen[a.OS+"/"+a.Arch] = true
	}
	for _, want := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64", "windows/arm64"} {
		if !seen[want] {
			t.Errorf("no asset for %s", want)
		}
	}
}

func TestManifestAssetFindsThePlatform(t *testing.T) {
	m, err := ParseManifest(testVector(t, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := m.Asset("windows", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if a.Name != "reeve_1.2.3_windows_arm64.zip" {
		t.Errorf("asset = %s, want the windows/arm64 zip", a.Name)
	}
	if _, err := m.Asset("plan9", "mips"); !errors.Is(err, ErrNoAsset) {
		t.Errorf("plan9/mips: err = %v, want ErrNoAsset", err)
	}
}

// Everything ParseManifest refuses, each before any signature is looked
// at: the manifest is read strictly so a signed file means one thing.
func TestParseManifestRefusesMalformedManifests(t *testing.T) {
	with := func(version, published string, assets ...string) string {
		return `{"version":` + quote(version) + `,"publishedAt":` + quote(published) + `,"assets":[` + strings.Join(assets, ",") + `]}`
	}
	// One well-formed asset, its fields in the order the struct spells them.
	good := `{"os":"linux","arch":"amd64","name":"reeve_1.2.3_linux_amd64.tar.gz","url":"https://example.com/reeve_1.2.3_linux_amd64.tar.gz","sha256":"` + strings.Repeat("ab", 32) + `","size":15000000}`
	// edited is the manifest holding the good asset with one field changed.
	edited := func(old, new string) string {
		return with("1.2.3", "2026-11-28T08:00:00Z", strings.Replace(good, old, new, 1))
	}
	const sizeField = `"size":15000000`
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"not json", `version 1.2.3`, "manifest"},
		{"empty", "", "manifest"},
		{"trailing data", with("1.2.3", "2026-11-28T08:00:00Z", good) + "{}", "trailing"},
		{"two major parts", with("1.2", "2026-11-28T08:00:00Z", good), "semver"},
		{"v prefix", with("v1.2.3", "2026-11-28T08:00:00Z", good), "semver"},
		{"four parts", with("1.2.3.4", "2026-11-28T08:00:00Z", good), "semver"},
		{"leading zero", with("1.02.3", "2026-11-28T08:00:00Z", good), "semver"},
		{"empty version", with("", "2026-11-28T08:00:00Z", good), "semver"},
		{"a word", with("next", "2026-11-28T08:00:00Z", good), "semver"},
		{"no assets", with("1.2.3", "2026-11-28T08:00:00Z"), "asset"},
		{"assets missing", `{"version":"1.2.3","publishedAt":"2026-11-28T08:00:00Z"}`, "asset"},
		{"duplicate os/arch", with("1.2.3", "2026-11-28T08:00:00Z", good, good), "twice"},
		{"http off loopback", edited(`"url":"https://example.com/`, `"url":"http://example.com/`), "loopback"},
		{"http by name", edited(`"url":"https://example.com/`, `"url":"http://localhost/`), "loopback"},
		{"ftp", edited(`"url":"https://`, `"url":"ftp://`), "scheme"},
		{"no host", edited(`"url":"https://example.com/`, `"url":"https:///`), "host"},
		{"credentials in the url", edited(`"url":"https://`, `"url":"https://user:pw@`), "credentials"},
		{"short sha256", edited(strings.Repeat("ab", 32), "abcd"), "sha256"},
		{"sha256 with the prefix", edited(`"sha256":"`+strings.Repeat("ab", 32), `"sha256":"sha256:`+strings.Repeat("ab", 32)), "sha256"},
		{"uppercase sha256", edited(strings.Repeat("ab", 32), strings.Repeat("AB", 32)), "sha256"},
		{"non-hex sha256", edited(strings.Repeat("ab", 32), strings.Repeat("zz", 32)), "sha256"},
		{"size zero", edited(sizeField, `"size":0`), "size"},
		{"size negative", edited(sizeField, `"size":-1`), "size"},
		{"size missing", edited(","+sizeField, ""), "size"},
		{"name empty", edited(`"name":"reeve_1.2.3_linux_amd64.tar.gz"`, `"name":""`), "name"},
		{"name with a path", edited(`"name":"reeve_1.2.3_linux_amd64.tar.gz"`, `"name":"dir/reeve.tar.gz"`), "name"},
		{"name is a dot", edited(`"name":"reeve_1.2.3_linux_amd64.tar.gz"`, `"name":"."`), "name"},
		{"os empty", edited(`"os":"linux"`, `"os":""`), "os"},
		{"os uppercase", edited(`"os":"linux"`, `"os":"Linux"`), "os"},
		{"arch empty", edited(`"arch":"amd64"`, `"arch":""`), "arch"},
		{"unknown field", strings.Replace(with("1.2.3", "2026-11-28T08:00:00Z", good), `"version"`, `"minVersion":"1.0.0","version"`, 1), "unknown field"},
		{"asset unknown field", edited(sizeField, sizeField+`,"note":"x"`), "unknown field"},
		{"publishedAt not a time", with("1.2.3", "yesterday", good), "time"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseManifest([]byte(c.in))
			if err == nil {
				t.Fatal("ParseManifest accepted a malformed manifest")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want it to name %q", err, c.want)
			}
			if errors.Is(err, ErrVerify) || errors.Is(err, ErrNoAsset) || errors.Is(err, ErrVersion) || errors.Is(err, ErrNoKey) {
				t.Errorf("a malformed manifest must not be a sentinel: %v", err)
			}
		})
	}
}

// The valid shapes the table above would otherwise leave untested: a
// prerelease and a build are semver, and http is fine on loopback.
func TestParseManifestAcceptsTheEdgeShapes(t *testing.T) {
	for _, v := range []string{"0.0.0", "1.2.3-rc.1", "0.0.1-next", "1.2.3+build.5", "10.20.30-1-gabcdef-dirty"} {
		b := []byte(`{"version":"` + v + `","publishedAt":"2026-11-28T08:00:00Z","assets":[{"os":"linux","arch":"amd64","name":"a.tar.gz","url":"https://example.com/a.tar.gz","sha256":"` + strings.Repeat("ab", 32) + `","size":1}]}`)
		if _, err := ParseManifest(b); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
	for _, u := range []string{"http://127.0.0.1:4747/a.tar.gz", "http://[::1]:4747/a.tar.gz", "https://example.com/a.tar.gz"} {
		b := []byte(`{"version":"1.2.3","publishedAt":"2026-11-28T08:00:00Z","assets":[{"os":"linux","arch":"amd64","name":"a.tar.gz","url":"` + u + `","sha256":"` + strings.Repeat("ab", 32) + `","size":1}]}`)
		if _, err := ParseManifest(b); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
