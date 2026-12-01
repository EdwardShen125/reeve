# The README's demo, recorded with VHS (https://cassidoo.co/vhs): `vhs docs/demo.tape`
# from the repository root writes docs/demo.gif. It is the MCP path: a Codex session calling
# reeve's tools through `reeve mcp serve`, one exec the policy pre-approves and one that comes
# back as approval_required and is put to the user. REEVE_DEMO_BIN names a release binary
# (the recording does not fetch it); the daemon, the data root and the project live under
# /tmp/reeve-demo*, the card's node name comes from the config, and the session's MCP servers
# are the demo's alone (the host's other servers are disabled for the run, nothing on disk
# is touched: Codex takes the registration as -c overrides; other-server stands for
# whatever MCP servers the host's own Codex config lists, disabled so the recording shows
# reeve alone).
Set Shell "zsh"
Set FontSize 16
Set Width 1150
Set Height 700
Set TypingSpeed 35ms

Hide
Type "export PS1='$ ' CLICOLOR=0; pkill -f 'reeve serve --home /tmp/reeve-demo'; rm -rf /tmp/reeve-demo-proj /tmp/reeve-demo-bin; mkdir -p /tmp/reeve-demo-proj /tmp/reeve-demo-bin; cp $REEVE_DEMO_BIN /tmp/reeve-demo-bin/reeve" Enter
Type "(/tmp/reeve-demo-bin/reeve serve --home /tmp/reeve-demo --log-level warn > /tmp/reeve-demo/serve.log 2>&1 &); until [ -S /tmp/reeve-demo/run/control.sock ]; do sleep 0.2; done" Enter
Type "echo '#!/bin/zsh' > /tmp/reeve-demo-proj/go.sh; echo 'exec codex -c check_for_update_on_startup=false -c mcp_servers.other-server.enabled=false -c mcp_servers.reeve.command=/tmp/reeve-demo-bin/reeve -c \047mcp_servers.reeve.args=[\042mcp\042,\042serve\042,\042--home\042,\042/tmp/reeve-demo\042]\047' >> /tmp/reeve-demo-proj/go.sh; cd /tmp/reeve-demo-proj; chmod +x go.sh" Enter
Ctrl+L
Type "./go.sh" Enter
Sleep 10s
Show

Type "Use the reeve MCP tools to run `git --version` in home://Documents on this machine, and show me the output." Enter
Sleep 16s

Enter
Sleep 14s

Type "Now run `sw_vers` there. If reeve asks for approval, show me the request and wait for my answer." Enter
Sleep 16s

Enter
Sleep 14s

Type "allow it once" Enter
Sleep 16s

Sleep 3s
Hide
Ctrl+C
Sleep 1s
Ctrl+C
