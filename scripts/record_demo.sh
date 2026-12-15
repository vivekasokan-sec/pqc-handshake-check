#!/bin/sh
# Record a lab demo. The visible prompt is viveka@viveka-lab.
# Run from the repository root: asciinema rec -q -c scripts/record_demo.sh docs/demo/pqc-handshake-check.cast
cd "$(dirname "$0")/.." || exit 1
export PATH="$PWD/.venv/bin:$PATH"
export COLUMNS=140
export TERM=xterm-256color
prompt='viveka@viveka-lab:~$'
printf '%s %s\n' "$prompt" 'pqc-handshake-check --version'
pqc-handshake-check --version
printf '%s %s\n' "$prompt" 'pqc-handshake-check --delay 0 --timeout 5 127.0.0.1:18448 127.0.0.1:18449 127.0.0.1:18450'
pqc-handshake-check --delay 0 --timeout 5 127.0.0.1:18448 127.0.0.1:18449 127.0.0.1:18450
status=$?
printf '%s %s\n' "$prompt" 'echo $?'
printf '%s\n' "$status"
printf '%s\n' "$prompt"
