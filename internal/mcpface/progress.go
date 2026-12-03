package mcpface

import (
	"context"
	"sync/atomic"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Progress a long tool reports reaches the caller as MCP progress
// notifications, under the token the call named in its _meta: a call that
// named none gets none, and a session that stopped receiving ends the
// reporting without ending the tool. The face builds the reporter from the
// call and hangs it on the context the backend is called with; a proxy
// that keeps working after the call keeps the context's values.

type progressKey struct{}

type progressReporter struct {
	notify func(ctx context.Context, progress, total int64, message string)
}

// withProgress hangs the reporter on ctx; a nil notify reports nothing.
func withProgress(ctx context.Context, notify func(ctx context.Context, progress, total int64, message string)) context.Context {
	if notify == nil {
		return ctx
	}
	return context.WithValue(ctx, progressKey{}, progressReporter{notify})
}

// progressNotifier is the session's NotifyProgress under the call's
// token, or nil when the call named none or has no session. One failure
// (the session is gone) turns the rest off.
func progressNotifier(req *mcp.CallToolRequest) func(ctx context.Context, progress, total int64, message string) {
	if req == nil || req.Session == nil {
		return nil
	}
	token := req.Params.GetProgressToken()
	if token == nil {
		return nil
	}
	var alive atomic.Bool
	alive.Store(true)
	return func(ctx context.Context, progress, total int64, message string) {
		if !alive.Load() {
			return
		}
		err := req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{
			ProgressToken: token,
			Progress:      float64(progress),
			Total:         float64(total),
			Message:       message,
		})
		if err != nil {
			alive.Store(false)
		}
	}
}

// NotifyProgress reports progress, of total, with a message, to the caller
// of the tool ctx serves when it named a progress token; otherwise it does
// nothing. Safe from any goroutine holding ctx's values.
func NotifyProgress(ctx context.Context, progress, total int64, message string) {
	r, ok := ctx.Value(progressKey{}).(progressReporter)
	if !ok || r.notify == nil {
		return
	}
	r.notify(ctx, progress, total, message)
}
