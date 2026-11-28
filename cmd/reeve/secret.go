package main

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/secrets"
)

func init() {
	extraCommands = append(extraCommands, newSecretCmd)
}

// secretNameResult and secretListResult mirror the daemon's answers.
type secretNameResult struct {
	Name string `json:"name"`
}

type secretListResult struct {
	Names []string `json:"names"`
}

// `reeve secret` manages the secrets a profile names (PROTOCOL section
// 8.6), over the local daemon's control endpoint only: this machine, as the
// owner. A value is read from stdin and never printed.
func newSecretCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "secret",
		Short: "Set, remove and list the secrets this machine's profiles name",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(newSecretSetCmd(), newSecretRmCmd(), newSecretLsCmd())
	return cmd
}

// `reeve secret set NAME` reads the value from stdin (all of it, with the
// one trailing newline a pipe adds trimmed) and stores it under NAME.
func newSecretSetCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "set <name>",
		Short: "Store a secret's value, read from stdin, on this machine",
		Long: "Store a secret's value, read from stdin, on this machine.\n" +
			"The name is what a profile's env_key or *_FROM entry refers to (1..120 chars of [A-Za-z0-9_.-]).\n" +
			"Example: printf %s \"$KEY\" | reeve secret set LLAM_KEY\n" +
			"The value is never echoed and never appears in logs, cards or the audit chain.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !secrets.ValidName(args[0]) {
				return fmt.Errorf("secret name %q: 1..120 chars of [A-Za-z0-9_.-]", args[0])
			}
			raw, err := io.ReadAll(cmd.InOrStdin())
			if err != nil {
				return fmt.Errorf("reading the value from stdin: %w", err)
			}
			value := trimTrailingNewline(string(raw))
			if value == "" {
				return errors.New("the value read from stdin is empty; pipe it in: printf %s \"$KEY\" | reeve secret set NAME")
			}
			c, root, err := clientFor("", home)
			if err != nil {
				return err
			}
			var res secretNameResult
			if err := c.Call(cmd.Context(), "reeve.secret.set", map[string]any{"name": args[0], "value": value}, &res); err != nil {
				return explain(err, root)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "secret %s set\n", res.Name)
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	return cmd
}

// `reeve secret rm NAME` removes a secret.
func newSecretRmCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "rm <name>",
		Short: "Remove a secret from this machine",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, root, err := clientFor("", home)
			if err != nil {
				return err
			}
			var res secretNameResult
			if err := c.Call(cmd.Context(), "reeve.secret.delete", map[string]any{"name": args[0]}, &res); err != nil {
				return explain(err, root)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "secret %s removed\n", res.Name)
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	return cmd
}

// `reeve secret ls` prints the names, one per line.
func newSecretLsCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "ls",
		Short: "List the secrets set on this machine, by name",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, root, err := clientFor("", home)
			if err != nil {
				return err
			}
			var res secretListResult
			if err := c.Call(cmd.Context(), "reeve.secret.list", map[string]any{}, &res); err != nil {
				return explain(err, root)
			}
			w := cmd.OutOrStdout()
			for _, n := range res.Names {
				fmt.Fprintln(w, n)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	return cmd
}

// trimTrailingNewline removes the one line ending a pipe or a terminal adds
// to the value (`echo`, a heredoc, a paste into a prompt that submits on
// Enter); a newline inside the value stays, and so does a blank final line.
func trimTrailingNewline(s string) string {
	if strings.HasSuffix(s, "\n") {
		s = strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r")
	}
	return s
}
