package mcpx

import (
	"context"

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/wire"
)

var (
	_ mcpface.ResourcesBackend = (*Backend)(nil)
	_ mcpface.FilesBackend     = (*Backend)(nil)
)

// Artifacts is reeve.resources.list (PROTOCOL section 8.4): the caller's
// jobs when jobID is empty, asked of the local daemon without the
// parameter; a named job's, asked of the daemon that runs it, as
// job_events is. The principal is not sent: over the control endpoint the
// daemon resolves the proxy as the owner, as for every other method. No
// jobs is an empty list.
func (b *Backend) Artifacts(ctx context.Context, _ wire.Principal, jobID string) ([]mcpface.JobArtifacts, error) {
	var r struct {
		Jobs []mcpface.JobArtifacts `json:"jobs"`
	}
	if err := b.callOn(ctx, b.clientFor(ctx, jobID), "reeve.resources.list", struct {
		JobID string `json:"jobId,omitempty"`
	}{jobID}, &r); err != nil {
		return nil, err
	}
	if r.Jobs == nil {
		return []mcpface.JobArtifacts{}, nil
	}
	return r.Jobs, nil
}

// ArtifactPage is reeve.resources.read: one page of a job's artifact, from
// the daemon that runs the job, starting at offset. The proxy's clients
// are Claude Code and Codex over stdio: they cannot fetch the daemon's
// signed url themselves (the proxy owns the connection, often a unix
// socket or a Windows pipe), so every read is answered inline, the url is
// dropped, and the client pages with _meta.reeve.offset. A daemon page
// off the contract is an internal_error rather than a half answer.
func (b *Backend) ArtifactPage(ctx context.Context, _ wire.Principal, jobID, name string, offset int64) (mcpface.ArtifactPage, error) {
	var page mcpface.ArtifactPage
	// No URL is asked for: the proxy answers none, and the node copies
	// nothing for a running job's large artifact.
	if err := b.callOn(ctx, b.clientFor(ctx, jobID), "reeve.resources.read", struct {
		JobID  string `json:"jobId"`
		Name   string `json:"name"`
		Offset int64  `json:"offset"`
		URL    bool   `json:"url"`
	}{jobID, name, offset, false}, &page); err != nil {
		return mcpface.ArtifactPage{}, err
	}
	if err := checkPage(jobID, name, offset, &page); err != nil {
		return mcpface.ArtifactPage{}, err
	}
	page.URL = ""
	return page, nil
}

// checkPage is whether the daemon's page is one the face can answer as
// is: text or blob, never both, at most InlineMax of it; the page that
// was asked for, inside the file; and a next page after this one, or
// none. An empty artifact's page carries neither. Anything else is the
// daemon's fault, so an internal_error.
func checkPage(jobID, name string, offset int64, page *mcpface.ArtifactPage) error {
	text, size := page.Text != "", len(page.Blob)
	if text {
		size = len(page.Text)
	}
	switch {
	case text && len(page.Blob) > 0:
		return wire.Errf(wire.CodeInternalError, "internal_error", "the daemon's page of %s/%s at %d carries both text and blob", jobID, name, page.Offset)
	case size == 0 && page.Size > 0:
		return wire.Errf(wire.CodeInternalError, "internal_error", "the daemon's page of %s/%s at %d carries neither text nor blob for a %d-byte artifact", jobID, name, page.Offset, page.Size)
	case page.Offset+int64(size) > page.Size:
		return wire.Errf(wire.CodeInternalError, "internal_error", "the daemon's page of %s/%s ends at %d, past the %d bytes of the artifact", jobID, name, page.Offset+int64(size), page.Size)
	case int64(size) > mcpface.InlineMax:
		return wire.Errf(wire.CodeInternalError, "internal_error", "the daemon's page of %s/%s at %d is %d bytes, over the %d a page may carry", jobID, name, page.Offset, size, mcpface.InlineMax)
	case page.Offset != offset:
		return wire.Errf(wire.CodeInternalError, "internal_error", "the daemon's page of %s/%s is at %d, not the %d asked for", jobID, name, page.Offset, offset)
	case page.NextOffset != 0 && page.NextOffset <= page.Offset:
		return wire.Errf(wire.CodeInternalError, "internal_error", "the daemon's page of %s/%s at %d names the next page at %d", jobID, name, page.Offset, page.NextOffset)
	}
	return nil
}

// FileTemplates is the two node-scoped file templates: the proxy reaches
// many daemons, and the uri names the node to read on.
func (b *Backend) FileTemplates() []string {
	return []string{mcpface.ResourceNodeHomeTemplate, mcpface.ResourceNodeFileTemplate}
}

// FilePage is reeve.resources.file (PROTOCOL section 8.4): one page of a
// file on the node the target names, from that node's daemon, starting
// at offset. The target resolves as a transfer tool's does; the url is
// dropped as ArtifactPage drops it, and a daemon page off the contract
// is an internal_error rather than a half answer.
func (b *Backend) FilePage(ctx context.Context, _ wire.Principal, target, path string, offset int64) (mcpface.FilePage, error) {
	c, _, err := b.transferTarget(ctx, target)
	if err != nil {
		return mcpface.FilePage{}, err
	}
	var page mcpface.FilePage
	// url false: the page's signed download would only be dropped below,
	// and the node would copy the file for it.
	if err := b.callOn(ctx, c, "reeve.resources.file", struct {
		Path   string `json:"path"`
		Offset int64  `json:"offset"`
		URL    bool   `json:"url"`
	}{path, offset, false}, &page); err != nil {
		return mcpface.FilePage{}, err
	}
	if err := checkFilePage(path, offset, &page); err != nil {
		return mcpface.FilePage{}, err
	}
	page.URL = ""
	return page, nil
}

// checkFilePage is checkPage for a file: text or blob, never both, at
// most InlineMax; the page asked for, inside the file; a next page after
// this one or none. Empty bytes are only an empty file's page, at the 0
// offset: a page inside a file carries bytes. Anything else is the
// daemon's fault, so an internal_error.
func checkFilePage(path string, offset int64, page *mcpface.FilePage) error {
	text, size := page.Text != "", len(page.Blob)
	if text {
		size = len(page.Text)
	}
	switch {
	case text && len(page.Blob) > 0:
		return wire.Errf(wire.CodeInternalError, "internal_error", "the daemon's page of %s at %d carries both text and blob", path, page.Offset)
	case size == 0 && page.Size > 0:
		return wire.Errf(wire.CodeInternalError, "internal_error", "the daemon's page of %s at %d carries neither text nor blob for a %d-byte file", path, page.Offset, page.Size)
	case page.Offset+int64(size) > page.Size:
		return wire.Errf(wire.CodeInternalError, "internal_error", "the daemon's page of %s ends at %d, past the %d bytes of the file", path, page.Offset+int64(size), page.Size)
	case int64(size) > mcpface.InlineMax:
		return wire.Errf(wire.CodeInternalError, "internal_error", "the daemon's page of %s at %d is %d bytes, over the %d a page may carry", path, page.Offset, size, mcpface.InlineMax)
	case page.Offset != offset:
		return wire.Errf(wire.CodeInternalError, "internal_error", "the daemon's page of %s is at %d, not the %d asked for", path, page.Offset, offset)
	case page.NextOffset != 0 && page.NextOffset <= page.Offset:
		return wire.Errf(wire.CodeInternalError, "internal_error", "the daemon's page of %s at %d names the next page at %d", path, page.Offset, page.NextOffset)
	}
	return nil
}
