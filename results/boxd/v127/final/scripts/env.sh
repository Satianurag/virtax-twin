#!/usr/bin/env bash
# Shared env for HOME-348 final-binary top-up on twin-a (final binary from swarm/v127-final).
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$HOME/bin:$PATH"
export VIRTAX_API="${VIRTAX_API:-10.45.223.14}"
if [ -z "${VIRTAX_API_KEY:-}" ] && [ -f "$HOME/.virtax-api-key" ]; then
  export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
fi
FINAL="$HOME/v127-final"
TWIN="$FINAL/twin-src/target/release/twin"
VX="$HOME/.local/bin/vx"
SSH_KEY="$HOME/.ssh/twin_efi"
SSH=(ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR)
# shellcheck disable=SC1091
source "$HOME/p1/state.env"
