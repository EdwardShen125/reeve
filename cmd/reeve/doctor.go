package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/mcpface"
)

func init() { extraCommands = append(extraCommands, newDoctorCmd) }

// `reeve doctor` turns a node's card into findings over reeve.doctor
// (PROTOCOL section 8.7) and prints one line per finding: the subject,
// its state and the fix, so the next command is on the screen. A node
// with nothing to report says so.
func newDoctorCmd() *cobra.Command {
	var home, target string
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Report what is wrong on a node, each finding with its fix",
		Long: "Report what is wrong on a node (PROTOCOL section 8.7): an agent missing, an auth that expired, a profile\n" +
			"whose endpoint fails, a network without TLS, a newer reeve release (when upgrade.check is on).\n" +
			"One line per finding: subject, state and the exact fix\n" +
			"(the vendor's install command, the login command, the policy key). Read-only.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, root, err := clientFor("", home)
			if err != nil {
				return err
			}
			findings, err := c.Doctor(cmd.Context(), target)
			if err != nil {
				return explain(err, root)
			}
			printFindings(cmd.OutOrStdout(), findings)
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	cmd.Flags().StringVar(&target, "target", "", "node name or node id to examine (default: this machine)")
	return cmd
}

// printFindings prints `subject  state  fix` per finding; a finding
// without a fix prints its subject and state only, and an empty list
// says there is nothing to report.
func printFindings(w io.Writer, findings []mcpface.Finding) {
	if len(findings) == 0 {
		fmt.Fprintln(w, "nothing to report")
		return
	}
	for _, f := range findings {
		line := fleet.Sanitize(f.Subject) + "  " + fleet.Sanitize(f.State)
		if strings.TrimSpace(f.Fix) != "" {
			line += "  " + fleet.Sanitize(f.Fix)
		}
		fmt.Fprintln(w, line)
	}
}
