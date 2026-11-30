# Security policy

Reeve is a daemon that runs commands on machines you own, so a vulnerability in it is a vulnerability in every machine it serves. Please report what you find privately.

## Reporting

Use the repository's private vulnerability reporting: Security tab → Report a vulnerability. Do not open an issue.

A useful report names the version (`reeve version`), the platform, the principal it was reached as (owner over the control socket, a paired peer, a stranger on the network), the request or plan that triggers it, and what the audit log (`reeve audit verify` names the file) and the daemon's log show. A proof of concept that fails safely is welcome; one that damages a machine is not.

## What counts

- A gate that can be passed without the principal, surface, policy or approval it names (PROTOCOL section 7).
- A secret, a token or a pairing credential that leaves the machine in a card, an event, a log line, an audit row or a tool argument.
- A release manifest or archive that verifies without the key pinned in the binary.
- Anything in THREAT_MODEL.md's residual list that you can show is worse than stated.

Out of scope: a vendor CLI's own behaviour under `delegate`, a machine whose owner runs reeve with a policy that allows everything, and the trimmed card's unsigned projection (documented as by design).

## Support

Pre-release: the latest release is the only supported version. Reports are answered within a week; a fix lands as a release with the fix in its notes, and the reporter is credited unless they prefer otherwise.
