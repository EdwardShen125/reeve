# The README's demo, recorded with VHS (https://cassidoo.co/vhs): `vhs docs/demo.tape`
# from the repository root writes docs/demo.gif. REEVE_DEMO_BIN names a release binary
# (the recording does not fetch it); the daemon and the data root live under /tmp/reeve-demo,
# the card's node name comes from the config, and the "asks" command prints no hostname.
Output reeve-demo.gif
Set Shell "zsh"
Set FontSize 14
Set Width 1150
Set Height 560
Set TypingSpeed 45ms

Hide
Type "export REEVE_HOME=/tmp/reeve-demo REEVE_INSTALL_DIR=/tmp/reeve-demo/bin PS1='$ ' CLICOLOR=0" Enter
Type "export PATH=/tmp/reeve-demo/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin" Enter
Type "rm -rf /tmp/reeve-demo && mkdir -p /tmp/reeve-demo/bin /tmp/reeve-demo/config && cp \"$REEVE_DEMO_BIN\" /tmp/reeve-demo/bin/reeve && cd ~" Enter
Ctrl+L
Show

Type "reeve version" Enter
Sleep 2s

Set TypingSpeed 12ms
Type "cat > $REEVE_HOME/config/reeve.yaml <<'EOF'" Enter
Type "node: { name: mac-studio }" Enter
Type "policy:" Enter
Type "  repos:" Enter
Type "    allow: [home://Documents]      # the roots an exec may run in" Enter
Type "  commands:" Enter
Type "    allow: ['git *']   # pre-approved; anything else asks" Enter
Type "EOF" Enter
Set TypingSpeed 45ms
Sleep 2s

Type "reeve probe | head -22" Enter
Sleep 3s

Type "reeve serve --log-level warn &" Enter
Sleep 4s

Type "reeve policy explain --cmd 'git --version' --cwd home://Documents" Enter
Sleep 2s

Type "reeve exec --cwd home://Documents -- git --version" Enter
Sleep 4s

Type "reeve exec --cwd home://Documents -- sw_vers" Enter
Sleep 5s

Type "y" Enter
Sleep 4s

Type "reeve jobs" Enter
Sleep 2s

Type "reeve audit verify" Enter
Sleep 5s

Hide
Type "kill %1" Enter
