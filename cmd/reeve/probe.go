package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/probe"
	"github.com/EdwardShen125/reeve/internal/secrets"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// prober returns the function that produces this machine's unsigned card.
// The agents are detected in the environment a delegate run would get,
// which the profiles and the secret store shape: profiles answers it as
// it stands now (the file's and the overlay's), store may be nil. A probe
// that runs out of context returns partial facts and an error; the error
// is passed on, so serve and the refresh loop keep the last complete card
// instead of building one from them.
func prober(cfg *config.Config, key ed25519.PrivateKey, reg *agents.Registry, profiles func() map[string]config.Profile, store secrets.Store) func(context.Context) (wire.Card, error) {
	return func(ctx context.Context) (wire.Card, error) {
		facts, err := probe.Collect(ctx, probe.Options{})
		if err != nil {
			return wire.Card{}, err
		}
		facts = detectAgents(ctx, reg, facts, profiles(), store)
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

func newProbeCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "probe",
		Short: "Print this machine's signed card and exit",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, root, err := loadConfig(home)
			if err != nil {
				return err
			}
			key, err := identity.EnsureNodeKey(root)
			if err != nil {
				return err
			}
			// The file's profiles shape what Detect sees; the secret store
			// is not opened for a probe — doctor is the one that reads it.
			c, err := prober(cfg, key, agentRegistry(), func() map[string]config.Profile { return cfg.AgentProfiles }, nil)(cmd.Context())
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
	return cmd
}
