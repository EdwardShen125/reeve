package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/audit"
)

// `reeve audit verify` walks the hash chain under the data root and names
// the first line that does not hold (DESIGN: "reports the first line whose
// hash does not chain"). It never needs the daemon: the files are the record.
func newAuditCmd() *cobra.Command {
	var home string
	verify := &cobra.Command{
		Use:   "verify",
		Short: "Check the audit chain and name the first line that does not hold",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			root := home
			var err error
			if root == "" {
				if root, err = configHome(); err != nil {
					return err
				}
			}
			res, err := audit.Verify(root)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%d rows in %d files: chain intact\n", res.Rows, res.Files)
			return nil
		},
	}
	verify.Flags().StringVar(&home, "home", "", "data root (default $REEVE_HOME or ~/reeve)")
	auditCmd := &cobra.Command{
		Use:   "audit",
		Short: "The audit log: verify its hash chain",
	}
	auditCmd.AddCommand(verify)
	return auditCmd
}
