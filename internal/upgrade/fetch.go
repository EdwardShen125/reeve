package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

// FetchAsset downloads a to dir/<name> and verifies it: the body must be
// exactly a.Size bytes and must hash to a.SHA256, anything else being
// ErrVerify, since the signed manifest said otherwise. The archive lands
// under a .part name and is renamed into place only once it has passed, so
// a refused, failed or cancelled fetch leaves nothing under the asset's
// name. max is the cap (0: DefaultMaxAsset; an asset over it is refused
// before the first request), client nil: the default under the redirect
// policy. The asset's url, name, hash and size are checked here again,
// as a stored plan may carry an asset this package never parsed.
func FetchAsset(ctx context.Context, a Asset, dir string, max int64, client *http.Client) (path string, err error) {
	if max <= 0 {
		max = DefaultMaxAsset
	}
	if err := baseName(a.Name); err != nil {
		return "", fmt.Errorf("asset name: %w", err)
	}
	if !sha256RE.MatchString(a.SHA256) {
		return "", fmt.Errorf("asset %s: sha256 %q must be 64 lower-case hex digits", a.Name, a.SHA256)
	}
	if a.Size <= 0 {
		return "", fmt.Errorf("asset %s: size %d must be over zero", a.Name, a.Size)
	}
	if a.Size > max {
		return "", fmt.Errorf("asset %s is %d bytes, over the %d-byte cap", a.Name, a.Size, max)
	}
	if err := checkURL(a.URL); err != nil {
		return "", fmt.Errorf("asset url: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	if err != nil {
		return "", err
	}
	resp, err := fetchClient(client, assetTimeout).Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s answered %s", a.URL, resp.Status)
	}
	part := filepath.Join(dir, a.Name+".part")
	remove := func() { _ = os.Remove(part) }
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644) // #nosec G302 G304 -- a public download, written under the asset's checked name in the caller's dir
	if err != nil {
		return "", err
	}
	h := sha256.New()
	// One byte past the size tells "more than the manifest says" without
	// reading a byte more than the cap allows.
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, a.Size+1))
	closeErr := f.Close()
	if copyErr != nil {
		remove()
		return "", fmt.Errorf("reading %s: %w", a.URL, copyErr)
	}
	if closeErr != nil {
		remove()
		return "", closeErr
	}
	if n != a.Size {
		remove()
		return "", fmt.Errorf("%w: asset %s is %d bytes, the manifest says %d", ErrVerify, a.Name, n, a.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != a.SHA256 {
		remove()
		return "", fmt.Errorf("%w: asset %s hashes to %s, the manifest says %s", ErrVerify, a.Name, got, a.SHA256)
	}
	path = filepath.Join(dir, a.Name)
	if err := os.Rename(part, path); err != nil {
		remove()
		return "", err
	}
	return path, nil
}
