// Command reeve is the one binary. M0 ships serve, probe, hello and version;
// the proxy, the approve bridge and the rest arrive with their milestones.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/daemon"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/probe"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// version is set with -ldflags "-X main.version=...".
var version = "0.0.0-dev"

// capabilities is what this daemon answers on reeve.hello.
var capabilities = []string{"reeve.hello", "reeve.describe", "reeve.fleet"}

func main() {
	var logLevel string
	root := &cobra.Command{
		Use:           "reeve",
		Short:         "Device layer for AI agents on machines you own.",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetVersionTemplate("reeve {{.Version}}\n")
	root.PersistentFlags().StringVar(&logLevel, "log-level", "info", "debug | info | warn | error")
	root.AddCommand(newServeCmd(), newProbeCmd(), newHelloCmd(), newVersionCmd())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "reeve:", err)
		os.Exit(1)
	}
}

func logger(level string) *slog.Logger {
	var lv slog.Level
	if err := lv.UnmarshalText([]byte(level)); err != nil {
		lv = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lv}))
}

// ownCard probes this machine and builds the unsigned card.
func ownCard(cfg *config.Config, log *slog.Logger) (wire.Card, error) {
	key, err := identity.EnsureNodeKey(config.Home())
	if err != nil {
		return wire.Card{}, err
	}
	facts := probe.Collect(context.Background(), probe.Options{})
	return card.Build(card.BuildInput{
		NodeID:           identity.NodeID(key.Public()),
		Name:             cfg.Node.Name,
		Facts:            facts,
		DelegateAllow:    cfg.Policy.Delegate.Allow,
		TransferMaxBytes: int64(cfg.Policy.Transfer.MaxBytes),
		Now:              time.Now().UTC(),
	}), nil
}

func newServeCmd() *cobra.Command {
	var home, listen, logLevel string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the node daemon on this machine",
		RunE: func(cmd *cobra.Command, _ []string) error {
			log := logger(logLevel)
			if home != "" {
				if err := os.Setenv("REEVE_HOME", home); err != nil {
					return err
				}
			}
			cfg, err := config.Load("")
			if err != nil {
				return err
			}
			if listen != "" {
				cfg.Listen = listen
			}
			c, err := ownCard(cfg, log)
			if err != nil {
				return err
			}
			s := daemon.New(daemon.Options{Config: cfg, Card: c, Version: version, Capabilities: capabilities, Log: log})
			ln, err := net.Listen("tcp", cfg.Listen)
			if err != nil {
				return err
			}
			srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "reeve %s  node %s (%s)  listening on %s\n", version, c.NodeID, cfg.Node.Name, ln.Addr())
			fmt.Fprintf(out, "hello: curl -sS -X POST http://%s/v1/rpc -H 'content-type: application/json' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"reeve.hello\",\"params\":{\"protocolVersion\":\"1\"}}'\n", ln.Addr())
			errCh := make(chan error, 1)
			go func() { errCh <- srv.Serve(ln) }()
			select {
			case err := <-errCh:
				return err
			case <-cmd.Context().Done():
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return srv.Shutdown(ctx)
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root (default $REEVE_HOME or ~/reeve)")
	cmd.Flags().StringVar(&listen, "listen", "", "listen address (default from reeve.yaml, :4747)")
	cmd.Flags().StringVar(&logLevel, "log-level", "info", "debug | info | warn | error")
	return cmd
}

func newProbeCmd() *cobra.Command {
	var home, logLevel string
	cmd := &cobra.Command{
		Use:   "probe",
		Short: "Print this machine's unsigned card and exit",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if home != "" {
				if err := os.Setenv("REEVE_HOME", home); err != nil {
					return err
				}
			}
			cfg, err := config.Load("")
			if err != nil {
				return err
			}
			c, err := ownCard(cfg, logger(logLevel))
			if err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(c)
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root (default $REEVE_HOME or ~/reeve)")
	cmd.Flags().StringVar(&logLevel, "log-level", "info", "debug | info | warn | error")
	return cmd
}

func newHelloCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hello [target]",
		Short: "Call reeve.hello on a target (default http://127.0.0.1:4747) and print the answer",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "http://127.0.0.1:4747"
			if len(args) == 1 {
				target = strings.TrimRight(args[0], "/")
			}
			body, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0", "id": "hello", "method": "reeve.hello",
				"params": wire.HelloParams{ProtocolVersion: wire.ProtocolVersion, ClientInfo: map[string]any{"name": "reeve", "version": version}},
			})
			req, err := http.NewRequestWithContext(cmd.Context(), http.MethodPost, target+"/v1/rpc", strings.NewReader(string(body)))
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
				return errors.New(rpc.Error.Message + " (" + rpc.Error.Data.Reason + ")")
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(rpc.Result)
		},
	}
	return cmd
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{Use: "version", Short: "Print the version", Run: func(cmd *cobra.Command, _ []string) {
		fmt.Fprintln(cmd.OutOrStdout(), version)
	}}
}
