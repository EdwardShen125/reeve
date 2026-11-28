# Pinned Codex app-server protocol schema

Generated offline (no network, no login) from `codex-cli 0.144.6` with:

    codex app-server generate-json-schema --out <dir>

and copied as-is. The full bundle is 267 files / 3.4 MB; this directory keeps
only the files the adapter's types in `../protocol.go` reference:

- `ClientRequest.json`, `ServerRequest.json`, `ServerNotification.json`,
  `ClientNotification.json` and `JSONRPC*.json`: every method name, the
  request/response/notification envelopes, and the definitions the item
  shapes resolve to.
- `*RequestApproval*.json`: the three server-to-client approval requests
  and their responses (`decision` for commands and file changes,
  `permissions` + `scope` for `item/permissions/requestApproval`).
- `v1/`: `initialize`. `v2/`: thread start/resume, turn start, item and
  turn notifications, token usage.

The supported version range is `MinVersion`/`MaxVersion` in `../detect.go`.
To move the pin: regenerate into a scratch directory with the command
above, copy the same file list over these, re-record the fixtures in
`../testdata/` from the new schema, and update the range.
