#!/bin/sh
# Second moteur : image invitée Chromium (Camouwolf), à côté de l'image Firefox.
#   1. archive Camouwolf officielle (≈ 1,4 Go) ;
#   2. image invitée Chromium (guest/build.sh chromium, sudo pour mkosi) ;
#   3. image_chromium et son SHA-256 écrits dans ~/.config/koduck/koduck.toml.
# Usage : scripts/setup-chromium.sh   (après scripts/setup-vm.sh, sous votre compte)
# Place nécessaire pendant la construction : ≈ 10 Go ; il en reste ≈ 4,5 Go occupés ensuite.
set -eu
HERE="$(cd "$(dirname "$0")/.." && pwd)"
DATA="${XDG_DATA_HOME:-$HOME/.local/share}/koduck/vm"
CFG="${XDG_CONFIG_HOME:-$HOME/.config}/koduck/koduck.toml"
TAG="v158.0.8127.36-alpha.2"
VER="${TAG#v}"
URL="https://github.com/CamouBrowser/camouwolf/releases/download/$TAG/camouwolf-$VER-lin.x86_64.zip"
ZIP="$DATA/camouwolf-$VER-lin.x86_64.zip"
IMG="$DATA/guest-chromium.img"
say() { printf '\n== %s\n' "$*"; }

[ "$(id -u)" -ne 0 ] || { echo "À lancer sous votre compte, pas en root (sudo sera demandé quand il faut)."; exit 1; }
[ -f "$CFG" ] || { echo "$CFG absent : lancez d'abord scripts/setup-vm.sh"; exit 1; }
command -v mkosi >/dev/null 2>&1 || { echo "mkosi absent : lancez d'abord scripts/setup-vm.sh"; exit 1; }
mkdir -p "$DATA"

if [ ! -s "$IMG" ]; then
  # Place libre : archive + extraction + arborescence mkosi + image.
  need=10
  [ -s "$ZIP" ] && need=9
  free=$(df -Pk "$DATA" | awk 'NR==2 {print int($4/1048576)}')
  free_out=$(df -Pk "$HERE/guest" | awk 'NR==2 {print int($4/1048576)}')
  [ "$free_out" -lt "$free" ] && free=$free_out
  if [ "$free" -lt "$need" ]; then
    echo "Place insuffisante : $free Go libres, $need Go nécessaires pendant la construction."
    echo "Agrandissez le disque de la VM Kali (VMware : Settings > Hard Disk > Expand, puis"
    echo "sudo growpart et resize2fs), ou libérez de la place, puis relancez. Voir : df -h ~"
    exit 1
  fi
fi

say "Camouwolf $TAG"
if [ ! -s "$IMG" ] && [ ! -s "$ZIP" ]; then
  curl -fL --progress-bar -o "$ZIP.part" "$URL"
  mv "$ZIP.part" "$ZIP"
fi

if [ -s "$IMG" ]; then
  say "Image invitée Chromium déjà construite : $IMG (supprimez-la pour reconstruire)"
else
  say "Image invitée Chromium (plusieurs minutes, sudo pour mkosi)"
  sudo env PATH="$PATH" KODUCK_AGENT_BIN="$HERE/bin/silo-agent-statique" "$HERE/guest/build.sh" chromium "$ZIP"
  sudo chown -R "$(id -u):$(id -g)" "$HERE/guest/out"
  cp --sparse=always "$HERE/guest/out/guest-chromium.img" "$IMG.part"
  mv "$IMG.part" "$IMG"
  rm -f "$HERE/guest/out/guest-chromium.img"
  # L'archive n'est plus utile une fois l'image faite (1,4 Go).
  rm -f "$ZIP"
fi

say "Configuration ($CFG)"
cp "$CFG" "$CFG.avant-chromium"
SUM="$(sha256sum "$IMG" | cut -d' ' -f1)"
python3 -I - "$CFG" "$IMG" "$SUM" <<'PY'
import re, sys
cfg, img, s = sys.argv[1:]
t = open(cfg).read()
vals = {"image_chromium": img, "image_chromium_sha256": s}
head, sep, rest = t.partition("[isolation.vm]")
if not sep:
    sys.exit("section [isolation.vm] absente : lancez d'abord scripts/setup-vm.sh")
m = re.search(r"^\[", rest, re.M)
body, tail = (rest[:m.start()], rest[m.start():]) if m else (rest, "")
lines = [l for l in body.splitlines() if not re.match(r"\s*#?\s*(%s)\s*=" % "|".join(vals), l)]
lines += ['%s = "%s"' % kv for kv in vals.items()]
t = head + sep + "\n".join(lines).rstrip() + "\n\n" + tail
open(cfg, "w").write(t)
PY
echo "Écrit (ancienne version gardée dans $CFG.avant-chromium)."
say "Bilan"
"$HERE/bin/koduck" doctor || true
