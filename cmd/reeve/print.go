package main

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// pairedColumn answers the PAIRED cell for a node id: "self" for this
// machine's own card, "yes" for a node this machine holds a pairing
// credential for, "-" otherwise. nil knows nothing: "-" for every node.
type pairedColumn func(nodeID string) string

// printFleet is printFleetWith for a caller that knows no data root: PAIRED
// is "-" for every node.
func printFleet(w io.Writer, cards []wire.Card) {
	printFleetWith(w, cards, nil)
}

// printFleetWith renders cards as a table, PAIRED answered by paired. A
// trimmed card prints "-" for what it does not carry rather than a zero
// that would read as a measurement. Every peer string goes through
// fleet.Sanitize first: a tab or a newline in a name would break the rows,
// and an escape sequence would reach the terminal. The tabwriter's own tabs
// and newlines are the only control characters the output keeps.
func printFleetWith(w io.Writer, cards []wire.Card, paired pairedColumn) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tNODE\tPAIRED\tOS/ARCH\tAGENTS\tPRESENCE\tLOAD\tNOTES")
	for _, c := range cards {
		agents := make([]string, 0, len(c.Agents))
		for _, a := range c.Agents {
			s := fleet.Sanitize(a.Name) + " " + fleet.Sanitize(a.Version) + " " + fleet.Sanitize(a.Auth)
			if a.Profile != "" {
				s += " [" + fleet.Sanitize(a.Profile) + "]"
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
		state := "-"
		if paired != nil {
			state = paired(c.NodeID)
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
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s/%s\t%s\t%s\t%s\t%s\n",
			fleet.Sanitize(c.Name), fleet.Sanitize(c.NodeID), state, fleet.Sanitize(c.OS), fleet.Sanitize(c.Arch),
			agentText, fleet.Sanitize(c.Presence.State), load, strings.Join(notes, ", "))
	}
	_ = tw.Flush()
}
