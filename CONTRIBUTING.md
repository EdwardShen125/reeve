# Contributing

Reeve is pre-release: the contracts below are stable, the surface is still moving. Before a change, read the one document that owns it:

- [PROTOCOL.md](PROTOCOL.md): the wire, the MCP tools, policy and limits. It is the behaviour contract: a change in behaviour changes PROTOCOL in the same commit, and where it names a flag or a shape the binary does not have, the spec is corrected, not worked around in the binary.
- [ARCHITECTURE.md](ARCHITECTURE.md): packages, interfaces, the milestone table.
- [THREAT_MODEL.md](THREAT_MODEL.md): each attack, what stops it, what is residual.
- [DESIGN.md](DESIGN.md): the pre-code design. Where it and PROTOCOL disagree, PROTOCOL wins and DESIGN is corrected.

## Build and test

Go 1.26, no cgo.

```sh
go build ./...    # everything
make test         # go test ./...
make race         # CGO_ENABLED=1 go test -race ./...
make lint         # golangci-lint run; golangci-lint fmt for gofumpt
make smoke        # one machine end to end: hello, a trimmed card, an exec through the gates, audit verify
make cross        # the six release targets
```

CI runs `go vet` and the tests on Linux, macOS and Windows, lint and gofumpt, the cross build and a goreleaser snapshot. Run `-race` on the packages you touch before pushing. The Windows leg is the only Windows check most changes get: a platform assumption in a test (a POSIX path called absolute, a file mode, a quote character) fails there and nowhere else.

## What a change carries

- **A test per gate.** Every refusal names its rule and has a test that reads the name; a default-deny gate has a `doctor` finding for its empty default. An unexpected error is never `t.Skip`.
- **Stubs, never a vendor.** A test that execs a vendor CLI gets a PATH holding only the stub directory: never a real turn, never a login. The vendor's quota and the machine's credentials are not fixtures.
- **Teeth.** For a guarded line, break it once and see the named test fail before restoring it.
- **Docs in the same commit.** PROTOCOL for behaviour, ARCHITECTURE for a package or a milestone, README for a verb, a flag or a count, read from the code and never from the previous README.
- **One slice per commit.** The subject says what changed, in the imperative; the body says why. A fix to a commit that is no longer HEAD goes in with `git commit --fixup=<sha>` and `GIT_SEQUENCE_EDITOR=true git rebase -i --autosquash <sha>~1`, not as a whitespace commit on top.

## Questions and bugs

Open an issue with the version (`reeve version`), the platform, what you ran and what happened. A vulnerability is not an issue: [SECURITY.md](.github/SECURITY.md).

## License

MIT. A contribution is MIT under the same terms.
