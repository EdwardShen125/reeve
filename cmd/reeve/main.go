// Command reeve is the one binary. M0/M1 ship serve, probe, hello, list and
// version; the proxy, the approve bridge and the rest arrive with their
// milestones.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/daemon"
	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/probe"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// version is set with -ldflags "-X main.version=...".
var version = "0.0.0-dev"

// capabilities is what this daemon answers on reeve.hello.
var capabilities = []string{"reeve.hello", "reeve.describe", "reeve.fleet"}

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

func logger(level string) *slog.Logger {
	var lv slog.Level
	if err := lv.UnmarshalText([]byte(level)); err != nil {
		lv = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lv}))
}

// loadConfig resolves the data root and reeve.yaml, applying the --home flag.
func loadConfig(home string) (*config.Config, error) {
	if home != "" {
		if err := os.Setenv("REEVE_HOME", home); err != nil {
			return nil, err
		}
	}
	return config.Load("")
}

// prober returns the function that produces this machine's unsigned card.
func prober(cfg *config.Config, key ed25519.PrivateKey) func(context.Context) (wire.Card, error) {
	return func(ctx context.Context) (wire.Card, error) {
		facts := probe.Collect(ctx, probe.Options{})
		return card.Build(card.BuildInput{
			NodeID:           identity.NodeID(key.Public()),
			Name:             cfg.Node.Name,
			Facts:            facts,
			DelegateAllow:    cfg.Policy.Delegate.Allow,
			TransferMaxBytes: int64(cfg.Policy.Transfer.MaxBytes),
			Now:              time.Now().UTC(),
		}), nil
	}
}

func newServeCmd() *cobra.Command {
	var home, listen, logLevel string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the node daemon on this machine",
		RunE: func(cmd *cobra.Command, _ []string) error {
			log := logger(logLevel)
			cfg, err := loadConfig(home)
			if err != nil {
				return err
			}
			if listen != "" {
				cfg.Listen = listen
			}
			key, err := identity.EnsureNodeKey(config.Home())
			if err != nil {
				return err
			}
			probeNow := prober(cfg, key)
			c, err := probeNow(cmd.Context())
			if err != nil {
				return err
			}
			peers := fleet.New(fleet.Options{Peers: cfg.Discovery.Static, Log: log})
			s := daemon.New(daemon.Options{
				Config: cfg, Key: key, Card: c, Probe: probeNow, Fleet: peers,
				Version: version, Capabilities: capabilities, Log: log,
			})
			ln, err := net.Listen("tcp", cfg.Listen)
			if err != nil {
				return err
			}
			srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "reeve %s  node %s (%s)  listening on %s  peers %d\n", version, c.NodeID, cfg.Node.Name, ln.Addr(), len(cfg.Discovery.Static))
			fmt.Fprintf(out, "hello: curl -sS -X POST http://%s/v1/rpc -H 'content-type: application/json' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"reeve.hello\",\"params\":{\"protocolVersion\":\"1\"}}'\n", ln.Addr())
			go func() { _ = s.Run(cmd.Context()) }()
			go peers.Run(cmd.Context(), daemon.RefreshInterval)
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
		Short: "Print this machine's signed card and exit",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(home)
			if err != nil {
				return err
			}
			key, err := identity.EnsureNodeKey(config.Home())
			if err != nil {
				return err
			}
			c, err := prober(cfg, key)(cmd.Context())
			if err != nil {
				return err
			}
			signed, err := card.Sign(c, key)
			if err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(signed)
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root (default $REEVE_HOME or ~/reeve)")
	cmd.Flags().StringVar(&logLevel, "log-level", "info", "debug | info | warn | error")
	return cmd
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
		return errors.New(rpc.Error.Message + " (" + rpc.Error.Data.Reason + ")")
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

func newHelloCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "hello [target]",
		Short: "Call reeve.hello on a target (default http://127.0.0.1:4747) and print the answer",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			params := wire.HelloParams{ProtocolVersion: wire.ProtocolVersion, ClientInfo: map[string]any{"name": "reeve", "version": version}}
			var result json.RawMessage
			if err := call(cmd.Context(), targetArg(args), "reeve.hello", params, &result); err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(&result)
		},
	}
}

func newListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list [target]",
		Short: "List the machines a daemon sees: itself and its peers",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var cards []wire.Card
			if err := call(cmd.Context(), targetArg(args), "reeve.fleet", nil, &cards); err != nil {
				return err
			}
			printFleet(cmd.OutOrStdout(), cards)
			return nil
		},
	}
}

// printFleet renders cards as a table. A trimmed card prints "-" for what it
// does not carry rather than a zero that would read as a measurement.
func printFleet(w io.Writer, cards []wire.Card) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tNODE\tOS/ARCH\tAGENTS\tPRESENCE\tLOAD\tNOTES")
	for _, c := range cards {
		agents := make([]string, 0, len(c.Agents))
		for _, a := range c.Agents {
			s := a.Name + " " + a.Version + " " + a.Auth
			if a.Profile != "" {
				s += " [" + a.Profile + "]"
			}
			agents = append(agents, s)
		}
		agentText := strings.Join(agents, ", ")
		if agentText == "" {
			agentText = "-"
		}
		load := "-"
		if !c.Trimmed {
			load = fmt.Sprintf("%.2f", c.Load.CPU1m)
		}
		var notes []string
		if c.Stale {
			notes = append(notes, "stale")
		}
		if c.Trimmed {
			notes = append(notes, "trimmed")
		} else if c.Sig == nil {
			notes = append(notes, "unsigned")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s/%s\t%s\t%s\t%s\t%s\n", c.Name, c.NodeID, c.OS, c.Arch, agentText, c.Presence.State, load, strings.Join(notes, ", "))
	}
	_ = tw.Flush()
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{Use: "version", Short: "Print the version", Run: func(cmd *cobra.Command, _ []string) {
		fmt.Fprintln(cmd.OutOrStdout(), version)
	}}
}
