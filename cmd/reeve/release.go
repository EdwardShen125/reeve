package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/upgrade"
)

func init() { extraCommands = append(extraCommands, newReleaseManifestCmd) }

// releaseDownloadBase is where a release's archives are downloaded from:
// the GitHub release of tag v<version> (PROTOCOL 8.9: HTTPS only, GitHub
// Releases the channel).
const releaseDownloadBase = "https://github.com/EdwardShen125/reeve/releases/download"

// The six targets .goreleaser.yaml builds, with the archive format of
// each: a zip on windows, a tar.gz elsewhere.
var releaseTargets = map[string]string{
	"linux": "tar.gz", "darwin": "tar.gz", "windows": "zip",
}

const releaseArchs = "amd64 arm64"

// `reeve release-manifest` writes dist/manifest.json for a GoReleaser dist
// (PROTOCOL 8.9, ARCHITECTURE build): one asset per os/arch, named the way
// the archives are, with each archive's sha256 and size, and prints the
// minisign command that signs it. Signing is minisign's own step with the
// owner's key: the private key never enters Go. Every archive is opened
// and must hold the one binary, and the manifest is parsed with the
// targets' own reader before it is written, so a release every target
// would refuse is refused here first.
func newReleaseManifestCmd() *cobra.Command {
	var dir, version, urlBase string
	cmd := &cobra.Command{
		Use:   "release-manifest",
		Short: "Write the release manifest for a GoReleaser dist and print the minisign command that signs it",
		Long: "Write dist/manifest.json for a GoReleaser dist (PROTOCOL 8.9): one asset per os/arch, named\n" +
			"the way the archives are, with each archive's sha256 and size, then print the minisign\n" +
			"command that signs it. The version is read from the archive names unless --version\n" +
			"is given, and must then agree; the urls point at the GitHub release of v<version>\n" +
			"unless --url-base is given. Every archive must hold the one binary alone: the targets\n" +
			"refuse anything else (archives.files: [none*] in .goreleaser.yaml).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return releaseManifest(cmd.OutOrStdout(), dir, version, urlBase, time.Now())
		},
	}
	cmd.Flags().StringVar(&dir, "dir", "dist", "the GoReleaser dist directory")
	cmd.Flags().StringVar(&version, "version", "", "the release version (default: the one the archives are named after)")
	cmd.Flags().StringVar(&urlBase, "url-base", "", "where the archives are downloaded from (default: the GitHub release of v<version>)")
	return cmd
}

func releaseManifest(out io.Writer, dir, version, urlBase string, now time.Time) error {
	assets, err := distAssets(dir, version)
	if err != nil {
		return err
	}
	if urlBase == "" {
		urlBase = releaseDownloadBase + "/v" + assets[0].version
	}
	for i := range assets {
		assets[i].URL = strings.TrimSuffix(urlBase, "/") + "/" + assets[i].Name
	}
	list := make([]upgrade.Asset, len(assets))
	for i, a := range assets {
		list[i] = a.Asset
	}
	m := upgrade.Manifest{Version: assets[0].version, PublishedAt: now.UTC().Truncate(time.Second), Assets: list}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	// The targets' own reader decides whether this is a manifest: an http
	// url base, a platform twice, a version spelled wrong.
	if _, err := upgrade.ParseManifest(b); err != nil {
		return fmt.Errorf("the manifest would be refused by every target: %w", err)
	}
	path := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(path, b, 0o644); err != nil { // #nosec G306 -- the manifest is public: every target downloads it
		return err
	}
	fmt.Fprintf(out, "wrote %s for %s, %d assets:\n", path, m.Version, len(list))
	for _, a := range list {
		fmt.Fprintf(out, "  %-15s %s  %d bytes  %s\n", a.OS+"/"+a.Arch, a.Name, a.Size, a.SHA256)
	}
	fmt.Fprintf(out, "\nsign it with the release key (the key never enters reeve):\n\nminisign -S -m %s -x %s.minisig -t %q\n", path, path, "reeve "+m.Version)
	return nil
}

// distAsset is an archive in dist with the version its name carries.
type distAsset struct {
	upgrade.Asset
	version, format string
}

// distAssets lists the release archives in dir: the files named
// reeve_<version>_<os>_<arch>.tar.gz or .zip for one of the targets, with
// the format the target uses, all of one version (version, when given),
// each opened and found to hold the one binary.
func distAssets(dir, version string) ([]distAsset, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading %s (a GoReleaser dist; `goreleaser release --snapshot --skip=publish --clean` makes one): %w", dir, err)
	}
	var assets []distAsset
	seen := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		a, err := parseArchiveName(e.Name())
		if err != nil {
			continue // checksums.txt, artifacts.json, the raw builds: not archives
		}
		want, ok := releaseTargets[a.OS]
		if !ok {
			return nil, fmt.Errorf("%s: %s is not one of the release's platforms (linux, darwin, windows)", e.Name(), a.OS)
		}
		if want != a.format {
			return nil, fmt.Errorf("%s: %s archives are %s, not %s", e.Name(), a.OS, want, a.format)
		}
		if !strings.Contains(" "+releaseArchs+" ", " "+a.Arch+" ") {
			return nil, fmt.Errorf("%s: %s is not one of the release's architectures (%s)", e.Name(), a.Arch, releaseArchs)
		}
		if seen[a.OS+"/"+a.Arch] {
			return nil, fmt.Errorf("%s: %s/%s has two archives", e.Name(), a.OS, a.Arch)
		}
		seen[a.OS+"/"+a.Arch] = true
		path := filepath.Join(dir, e.Name())
		fi, err := e.Info()
		if err != nil {
			return nil, err
		}
		a.Size = fi.Size()
		sum, err := fileSHA256(path)
		if err != nil {
			return nil, err
		}
		a.SHA256 = sum
		// The target's own rule, before anything is published: one binary
		// and nothing else in the archive.
		staging, err := os.MkdirTemp("", "reeve-release-manifest-")
		if err != nil {
			return nil, err
		}
		_, xerr := upgrade.ExtractBinary(path, a.OS, staging)
		rerr := os.RemoveAll(staging)
		if xerr != nil {
			return nil, fmt.Errorf("%w: the targets refuse it too; archives.files: [none*] in .goreleaser.yaml keeps the binary alone", xerr)
		}
		if rerr != nil {
			return nil, rerr
		}
		assets = append(assets, a)
	}
	if len(assets) == 0 {
		return nil, fmt.Errorf("no archive named reeve_<version>_<os>_<arch>.tar.gz or .zip in %s", dir)
	}
	sort.Slice(assets, func(i, j int) bool {
		if assets[i].OS != assets[j].OS {
			return assets[i].OS < assets[j].OS
		}
		return assets[i].Arch < assets[j].Arch
	})
	for _, a := range assets {
		if a.version != assets[0].version {
			return nil, fmt.Errorf("the archives are of two versions, %s and %s", assets[0].version, a.version)
		}
	}
	if version != "" && version != assets[0].version {
		return nil, fmt.Errorf("--version is %s, the archives are %s", version, assets[0].version)
	}
	return assets, nil
}

// parseArchiveName reads reeve_<version>_<os>_<arch>.tar.gz or .zip
// (.goreleaser.yaml's name_template); anything else is not an archive of
// this release.
func parseArchiveName(name string) (distAsset, error) {
	var format string
	switch {
	case strings.HasSuffix(name, ".tar.gz"):
		format = "tar.gz"
	case strings.HasSuffix(name, ".zip"):
		format = "zip"
	default:
		return distAsset{}, errors.New("not an archive")
	}
	rest := strings.TrimSuffix(name, "."+format)
	parts := strings.Split(strings.TrimPrefix(rest, "reeve_"), "_")
	if !strings.HasPrefix(rest, "reeve_") || len(parts) != 3 {
		return distAsset{}, errors.New("not an archive")
	}
	return distAsset{Asset: upgrade.Asset{OS: parts[1], Arch: parts[2], Name: name}, version: parts[0], format: format}, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- an archive of the dist the owner named
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
