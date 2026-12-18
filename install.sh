#!/bin/sh
# Installs koduck and silo-agent into ~/.local/bin (no sudo), then writes the configuration.
# From a source checkout (no bin/ folder), the binaries are built first with cargo.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
DEST="${PREFIX:-$HOME/.local/bin}"
if [ ! -x "$HERE/bin/koduck" ] || [ ! -x "$HERE/bin/silo-agent-statique" ]; then
  command -v cargo >/dev/null 2>&1 || { echo "cargo not found: install Rust (https://rustup.rs) or use a release archive with bin/"; exit 1; }
  echo "Building from source (cargo build --release)..."
  ( cd "$HERE" && cargo build --release --locked )
  # Static agent for the guest image: no shared library inside the VM.
  ( cd "$HERE" && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked -p silo-agent --target x86_64-unknown-linux-gnu )
  mkdir -p "$HERE/bin"
  cp "$HERE/target/release/koduck" "$HERE/target/release/silo-agent" "$HERE/bin/"
  cp "$HERE/target/x86_64-unknown-linux-gnu/release/silo-agent" "$HERE/bin/silo-agent-statique"
fi
mkdir -p "$DEST"
install -m 0755 "$HERE/bin/koduck" "$DEST/koduck"
install -m 0755 "$HERE/bin/silo-agent" "$DEST/silo-agent"
echo "Installed: $DEST/koduck and $DEST/silo-agent"
for p in bwrap Xvfb x11vnc setxkbmap vncviewer tor; do
  command -v "$p" >/dev/null 2>&1 || MISSING="${MISSING:-} $p"
done
if [ -n "${MISSING:-}" ]; then
  echo "Missing:$MISSING"
  echo "  sudo env NEEDRESTART_MODE=l apt install bubblewrap xvfb x11vnc x11-xkb-utils tigervnc-viewer tor"
fi
case ":$PATH:" in
  *":$DEST:"*) ;;
  *) echo "Add $DEST to PATH: echo 'export PATH=\"$DEST:\$PATH\"' >> ~/.zshrc && . ~/.zshrc" ;;
esac
[ -f "${XDG_CONFIG_HOME:-$HOME/.config}/koduck/koduck.toml" ] || "$DEST/koduck" init
