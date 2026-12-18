#!/bin/sh
# Construit une image invitée Koduck 3 pour un moteur.
#   guest/build.sh firefox  <archive camoucat .zip>   → out/guest-firefox.img
#   guest/build.sh chromium <archive camouwolf .zip>  → out/guest-chromium.img
# Prérequis : mkosi (≥ 24), e2fsprogs, cargo avec la cible x86_64-unknown-linux-musl.
# Noyau : prendre le noyau publié pour Cloud Hypervisor (github.com/cloud-hypervisor/linux,
# fichier vmlinux), qui contient virtio-blk, virtio-vsock, virtio-rng et dm-crypt.
set -eu
ENGINE="${1:?firefox ou chromium}"
ARCHIVE="${2:?archive du moteur (.zip)}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
OUT="$HERE/out"
mkdir -p "$OUT"
case "$ENGINE" in
  firefox) DEST=opt/camoucat ;;
  chromium) DEST=opt/camouwolf ;;
  *) echo "moteur inconnu : $ENGINE" >&2; exit 2 ;;
esac

# 1. Agent statique (aucune bibliothèque partagée dans l'invité) : celui de l'archive
#    (bin/silo-agent-statique) s'il est fourni, sinon compilé ici.
AGENT="${KODUCK_AGENT_BIN:-}"
if [ -z "$AGENT" ] || [ ! -f "$AGENT" ]; then
  ( cd "$ROOT" && cargo build --release -p silo-agent --target x86_64-unknown-linux-musl )
  AGENT="$ROOT/target/x86_64-unknown-linux-musl/release/silo-agent"
fi
EXTRA="$(mktemp -d)"
trap 'rm -rf "$EXTRA"' EXIT
cp -a "$HERE/common/mkosi.extra/." "$EXTRA/"
install -D -m 0755 "$AGENT" "$EXTRA/usr/local/bin/silo-agent"

# 2. Moteur, tel que publié (l'archive est vérifiée par son SHA-256 dans le rapport final).
mkdir -p "$EXTRA/$DEST"
# Droits Unix gardés (camoucat-bin, bibliothèques… restent exécutables) ; dossier unique remonté.
python3 -I "$ROOT/tools/unzip-modes.py" "$ARCHIVE" "$EXTRA/$DEST"
chmod -R a+rX "$EXTRA/$DEST"
[ -x "$EXTRA/$DEST/camoucat-bin" ] || [ -x "$EXTRA/$DEST/camouwolf" ] || { echo "moteur introuvable à la racine de $DEST après extraction" >&2; exit 1; }
if [ "$ENGINE" = firefox ] && [ ! -f "$EXTRA/$DEST/version.json" ]; then
  # L'archive Camoucat ne contient pas version.json (constaté le 16/12/2026).
  printf '{"version":"159.0","build":"beta.48","interface":1}\n' > "$EXTRA/$DEST/version.json"
fi

# 3. Arborescence puis ext4 brut en lecture seule.
TREE="$OUT/tree-$ENGINE"
rm -rf "$TREE"
mkosi --directory "$HERE" --extra-tree "$EXTRA" --output-directory "$OUT" --output "tree-$ENGINE" --force build
# machine-id vide : systemd l'accepte sur une racine en lecture seule (il en met un en mémoire).
: > "$TREE/etc/machine-id"
chmod 0444 "$TREE/etc/machine-id"
SIZE_MB=$(( $(du -sm "$TREE" | cut -f1) * 13 / 10 + 64 ))
IMG="$OUT/guest-$ENGINE.img"
rm -f "$IMG"
mkfs.ext4 -q -L koduck-root -E root_owner=0:0 -d "$TREE" "$IMG" "${SIZE_MB}M"
rm -rf "$TREE"

echo
echo "Image : $IMG"
echo "Ajouter à ~/.config/koduck/koduck.toml, section [isolation.vm] :"
echo "  image_$ENGINE = \"$IMG\""
echo "  image_${ENGINE}_sha256 = \"$(sha256sum "$IMG" | cut -d' ' -f1)\""
echo "Archive du moteur : $(sha256sum "$ARCHIVE" | cut -d' ' -f1)  $(basename "$ARCHIVE")"
