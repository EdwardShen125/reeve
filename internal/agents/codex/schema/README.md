# The Codex app-server protocol schema the adapter reads

Generated offline (no network, no login) from `codex-cli 0.179.0` with:

    codex app-server generate-json-schema --out <dir>

and copied as-is. The full bundle is 333 files / 3.4 MB; this directory keeps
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

There is no version ceiling (`../detect.go`): `MinVersion` is the floor the
protocol the adapter speaks exists from, and `VerifiedVersion` is the
version this bundle was generated from. A newer minor runs with a note,
because the adapter reads approval requests strictly — an unknown method or
params that do not decode end the turn and approve nothing — and that, not a
ceiling, is what keeps a vendor change from being misread as approval.

The bundle was first generated from 0.144.6. Compared shape by shape with
descriptions dropped, 0.144.6 → 0.179.0 changed nothing the adapter reads:
the approval envelopes and responses are the same, the approval params gained
an optional `kind` (`CommandExecutionApprovalKind`) and renamed a path
type's definition (`AbsolutePathBuf` → `LegacyAppPathString`, a string),
and everything else is additive (new methods, new item types, new optional
capabilities). The recorded dialogues in `../testdata/` are from 0.144.6 and
stand.

To move `VerifiedVersion`: regenerate into a scratch directory with the
command above, diff the files semantically (a script that drops
`description` and `title` and compares the rest — a reworded description is
on every line of a regenerated file), copy the same file list over these
when nothing the adapter reads changed, re-record a dialogue in
`../testdata/` when something did, and update the constant.
