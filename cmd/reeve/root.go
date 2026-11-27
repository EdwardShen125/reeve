// Command reeve is the one binary. M0/M1 ship serve, probe, hello, list and
// version; the proxy, the approve bridge and the rest arrive with their
// milestones. One file per verb (ARCHITECTURE section 4); this file holds
// main, the root command, config loading and the RPC client the one-shot
// verbs share.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// version is set with -ldflags "-X main.version=...".
var version = "0.0.0-dev"

func main() {
	root := &cobra.Command{
		Use:           "reeve",
		Short:         "Device layer for AI agents on machines you own.",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetVersionTemplate("reeve {{.Version}}\n")
	root.AddCommand(newServeCmd(), newProbeCmd(), newHelloCmd(), newListCmd(), newVersionCmd())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "reeve:", err)
		os.Exit(1)
	}
}

// logger is the daemon's logger: JSON on stderr (ARCHITECTURE section 2), so
// another machine's agent can read it.
func logger(level string) *slog.Logger {
	var lv slog.Level
	if err := lv.UnmarshalText([]byte(level)); err != nil {
		lv = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lv}))
}

// loadConfig resolves the data root (the --home flag, else $REEVE_HOME, else
// ~/reeve) and reads reeve.yaml under it. The root comes back with the
// configuration because the node key and every other path hang off it. The
// process environment is never modified: a --home flag applies to this run
// only.
func loadConfig(home string) (*config.Config, string, error) {
	root := home
	var err error
	if root == "" {
		if root, err = config.Home(); err != nil {
			return nil, "", err
		}
	}
	cfg, err := config.LoadFrom(root)
	if err != nil {
		return nil, "", err
	}
	return cfg, root, nil
}

// call performs one JSON-RPC call against a target's daemon and decodes the result.
func call(ctx context.Context, target, method string, params, out any) error {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": method, "method": method, "params": params})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target+"/v1/rpc", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Reeve-Protocol-Version", wire.ProtocolVersion)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	var rpc wire.Response
	if err := json.NewDecoder(resp.Body).Decode(&rpc); err != nil {
		return fmt.Errorf("%s: not a JSON-RPC answer: %w", target, err)
	}
	if rpc.Error != nil {
		// data.reason is required by the protocol, but this is another
		// daemon's answer: it may be missing, and that must not panic here.
		reason := "no reason"
		if rpc.Error.Data != nil && rpc.Error.Data.Reason != "" {
			reason = rpc.Error.Data.Reason
		}
		return errors.New(rpc.Error.Message + " (" + reason + ")")
	}
	if out == nil {
		return nil
	}
	raw, err := json.Marshal(rpc.Result)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

func targetArg(args []string) string {
	if len(args) == 1 {
		return strings.TrimRight(args[0], "/")
	}
	return "http://127.0.0.1:4747"
}
