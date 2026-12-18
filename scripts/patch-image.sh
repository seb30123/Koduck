#!/bin/sh
# Met à jour l'image invitée SANS la reconstruire (quelques secondes au lieu de mkosi) :
#   - remplace l'agent du silo (/usr/local/bin/silo-agent) par bin/silo-agent-statique ;
#   - remplace koduck-agent.service (sortie de l'agent sur la console série) ;
#   - pose un /etc/machine-id vide (systemd refuse sinon de démarrer sur une racine en lecture seule).
# Puis réécrit l'empreinte SHA-256 de l'image dans ~/.config/koduck/koduck.toml.
# Usage : scripts/patch-image.sh [image]     (défaut : ~/.local/share/koduck/vm/guest-firefox.img)
# Aucun silo ne doit tourner (koduck silo list). Outils : debugfs et e2fsck (paquet e2fsprogs).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
DATA="${XDG_DATA_HOME:-$HOME/.local/share}/koduck/vm"
CFG="${KODUCK_CONFIG:-${XDG_CONFIG_HOME:-$HOME/.config}/koduck/koduck.toml}"
IMG="${1:-$DATA/guest-firefox.img}"
AGENT="${KODUCK_AGENT_BIN:-$ROOT/bin/silo-agent-statique}"
UNIT="$ROOT/guest/common/mkosi.extra/etc/systemd/system/koduck-agent.service"
PATH="$PATH:/usr/sbin:/sbin"

for f in "$IMG" "$AGENT" "$UNIT"; do
  [ -f "$f" ] || { echo "introuvable : $f" >&2; exit 1; }
done
command -v debugfs >/dev/null || { echo "debugfs manquant : sudo apt install e2fsprogs" >&2; exit 1; }
PIDS="$(pgrep -u "$(id -u)" -f "cloud-hypervisor.*$(basename "$IMG")" 2>/dev/null || true)"
if [ -n "$PIDS" ]; then
  echo "Une VM utilise encore l'image (pid : $(echo $PIDS)). Si koduck silo list n'affiche aucun silo," >&2
  echo "c'est une VM orpheline : koduck daemon stop l'arrête (Koduck 3.0.20 et plus), puis relancez ce script." >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
: > "$TMP/machine-id"

# rm échoue sans dommage si le fichier n'existe pas ; write ne remplace pas, d'où rm avant.
debugfs -w "$IMG" >"$TMP/debugfs.log" 2>&1 <<EOF
rm /usr/local/bin/silo-agent
write $AGENT /usr/local/bin/silo-agent
sif /usr/local/bin/silo-agent mode 0100755
sif /usr/local/bin/silo-agent uid 0
sif /usr/local/bin/silo-agent gid 0
rm /etc/systemd/system/koduck-agent.service
write $UNIT /etc/systemd/system/koduck-agent.service
sif /etc/systemd/system/koduck-agent.service mode 0100644
sif /etc/systemd/system/koduck-agent.service uid 0
sif /etc/systemd/system/koduck-agent.service gid 0
rm /etc/machine-id
write $TMP/machine-id /etc/machine-id
sif /etc/machine-id mode 0100444
sif /etc/machine-id uid 0
sif /etc/machine-id gid 0
EOF
# Droits du moteur : l'ancienne extraction (zipfile) perdait le bit exécutable.
ZIP="$(ls "$DATA"/camoucat-*-lin.x86_64.zip 2>/dev/null | head -1 || true)"
if [ -n "$ZIP" ]; then
  python3 -I "$ROOT/tools/unzip-modes.py" --list "$ZIP" "" > "$TMP/exec.txt"
  # L'archive Camoucat est à plat (camoucat-bin à la racine) : même chemin dans l'image.
  PREFIX=/opt/camoucat
  debugfs -R "stat $PREFIX/camoucat-bin" "$IMG" 2>/dev/null | grep -q "Type: regular" \
    || { echo "camoucat-bin absent de $PREFIX dans l'image : reconstruire (scripts/setup-vm.sh)" >&2; exit 1; }
  while read -r f; do echo "sif \"$PREFIX/$f\" mode 0100755"; done < "$TMP/exec.txt" > "$TMP/modes.cmd"
  debugfs -w -f "$TMP/modes.cmd" "$IMG" >"$TMP/modes.log" 2>&1
  if grep -qiE "not found|error" "$TMP/modes.log"; then
    grep -iE "not found|error" "$TMP/modes.log" | head -5 >&2
    echo "droits du moteur : des fichiers de l'archive manquent dans l'image" >&2
    exit 1
  fi
  echo "Moteur dans l'image : $PREFIX/camoucat-bin ($(wc -l < "$TMP/exec.txt") fichiers rendus exécutables)"
fi
if grep -qiE "error|no free space|could not allocate" "$TMP/debugfs.log"; then
  cat "$TMP/debugfs.log" >&2
  echo "debugfs a signalé une erreur (voir ci-dessus)." >&2
  exit 1
fi
# Vérification du système de fichiers (corrige les compteurs de blocs libres si besoin).
e2fsck -fp "$IMG" >/dev/null || [ $? -le 1 ] || { echo "e2fsck : image abîmée, reconstruire avec scripts/setup-vm.sh" >&2; exit 1; }

SUM="$(sha256sum "$IMG" | cut -d' ' -f1)"
if [ -f "$CFG" ] && grep -q '^image_firefox_sha256' "$CFG" && [ "$IMG" = "$DATA/guest-firefox.img" ]; then
  sed -i "s/^image_firefox_sha256 = .*/image_firefox_sha256 = \"$SUM\"/" "$CFG"
  echo "Empreinte mise à jour dans $CFG"
else
  echo "À mettre dans [isolation.vm] de $CFG : image_firefox_sha256 = \"$SUM\""
fi
echo "Image mise à jour : $IMG"
echo "  agent : $(sha256sum "$AGENT" | cut -d' ' -f1)"
echo "  image : $SUM"
