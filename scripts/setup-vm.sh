#!/bin/sh
# Prépare tout ce qu'il faut pour les silos micro-VM, sur Kali / Debian :
#   1. cloud-hypervisor (paquet apt, sinon binaire statique officiel de GitHub) ;
#   2. noyau invité vmlinux publié par le projet Cloud Hypervisor ;
#   3. archive Camoucat officielle ;
#   4. image invitée Firefox (guest/build.sh) ;
#   5. chemins et empreintes SHA-256 écrits dans ~/.config/koduck/koduck.toml.
# Usage : scripts/setup-vm.sh            (à lancer sous votre compte, sudo sera demandé)
# Tout est rangé dans ~/.local/share/koduck/vm. Rien n'est installé hors apt et ce dossier.
set -eu
HERE="$(cd "$(dirname "$0")/.." && pwd)"
DATA="${XDG_DATA_HOME:-$HOME/.local/share}/koduck/vm"
CFG="${XDG_CONFIG_HOME:-$HOME/.config}/koduck/koduck.toml"
CAMOUCAT_TAG="v159.0-beta.48"
mkdir -p "$DATA"
say() { printf '\n== %s\n' "$*"; }
gh_asset() { # dépôt, tag ("latest" ou nom), motif grep -E → URL de l'actif
  if [ "$2" = latest ]; then api="https://api.github.com/repos/$1/releases/latest"; else api="https://api.github.com/repos/$1/releases/tags/$2"; fi
  curl -fsSL "$api" | grep -o '"browser_download_url": *"[^"]*"' | cut -d'"' -f4 | grep -E "$3" | head -1
}

[ "$(id -u)" -ne 0 ] || { echo "À lancer sous votre compte, pas en root (sudo sera demandé quand il faut)."; exit 1; }
[ -e /dev/kvm ] || { echo "/dev/kvm absent : activez VT-x/EPT dans VMware (VM éteinte), puis recommencez."; exit 1; }
[ -w /dev/kvm ] || { echo "/dev/kvm non accessible : sudo usermod -aG kvm $USER, puis fermez et rouvrez la session."; exit 1; }

# needrestart (Kali/Debian) peut rester bloqué sur « Restarting services… » : mode liste seule,
# aucun redémarrage de service, aucune question.
APT="sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1 apt-get install -y -q"
say "Outils (apt)"
NEED=""
for t in curl:curl mkfs.ext4:e2fsprogs mkosi:mkosi python3:python3; do
  command -v "${t%%:*}" >/dev/null 2>&1 || NEED="$NEED ${t#*:}"
done
if [ -n "$NEED" ]; then
  $APT $NEED
else
  echo "Déjà installés : curl, e2fsprogs, mkosi, python3"
fi
if ! command -v cloud-hypervisor >/dev/null 2>&1; then
  $APT cloud-hypervisor || true
fi
if command -v cloud-hypervisor >/dev/null 2>&1; then
  CH="$(command -v cloud-hypervisor)"
else
  say "cloud-hypervisor absent d'apt : binaire statique officiel"
  url="$(gh_asset cloud-hypervisor/cloud-hypervisor latest '/cloud-hypervisor-static$')"
  [ -n "$url" ] || { echo "Actif cloud-hypervisor-static introuvable sur GitHub."; exit 1; }
  curl -fL --progress-bar -o "$DATA/cloud-hypervisor" "$url"
  chmod 0755 "$DATA/cloud-hypervisor"
  CH="$DATA/cloud-hypervisor"
fi
"$CH" --version

say "Noyau invité (github.com/cloud-hypervisor/linux)"
if [ ! -s "$DATA/vmlinux" ]; then
  url="$(gh_asset cloud-hypervisor/linux latest 'vmlinux.*x86_64|x86_64.*vmlinux|/vmlinux$')"
  [ -n "$url" ] || { echo "Noyau vmlinux introuvable dans la dernière version de cloud-hypervisor/linux."; exit 1; }
  curl -fL --progress-bar -o "$DATA/vmlinux" "$url"
fi

say "Camoucat $CAMOUCAT_TAG"
ZIP="$DATA/camoucat-$CAMOUCAT_TAG-lin.x86_64.zip"
if [ ! -s "$ZIP" ]; then
  url="$(gh_asset daijro/camoucat "$CAMOUCAT_TAG" 'lin\.x86_64\.zip$')"
  [ -n "$url" ] || { echo "Archive Linux x86_64 introuvable pour Camoucat $CAMOUCAT_TAG."; exit 1; }
  curl -fL --progress-bar -o "$ZIP" "$url"
fi

# mkosi tourne sous sudo : tout ce qu'il crée appartient à root. On rend la main à l'utilisateur.
sudo chown -R "$(id -u):$(id -g)" "$DATA"
if [ -s "$DATA/guest-firefox.img" ]; then
  say "Image invitée Firefox déjà construite : $DATA/guest-firefox.img (supprimez-la pour reconstruire)"
else
  say "Image invitée Firefox (plusieurs minutes, sudo pour mkosi)"
  sudo env PATH="$PATH" KODUCK_AGENT_BIN="$HERE/bin/silo-agent-statique" "$HERE/guest/build.sh" firefox "$ZIP"
  sudo chown -R "$(id -u):$(id -g)" "$HERE/guest/out"
  cp --sparse=always "$HERE/guest/out/guest-firefox.img" "$DATA/guest-firefox.img.part"
  mv "$DATA/guest-firefox.img.part" "$DATA/guest-firefox.img"
  rm -f "$HERE/guest/out/guest-firefox.img"
fi

say "Configuration ($CFG)"
[ -f "$CFG" ] || "$HERE/bin/koduck" init >/dev/null
cp "$CFG" "$CFG.avant-vm"
sumof() { sha256sum "$1" | cut -d' ' -f1; }
python3 -I - "$CFG" "$CH" "$DATA/vmlinux" "$(sumof "$DATA/vmlinux")" "$DATA/guest-firefox.img" "$(sumof "$DATA/guest-firefox.img")" <<'PY'
import re, sys
cfg, ch, k, ks, img, imgs = sys.argv[1:]
t = open(cfg).read()
vals = {"cloud_hypervisor": ch, "kernel": k, "kernel_sha256": ks, "image_firefox": img, "image_firefox_sha256": imgs}
head, sep, rest = t.partition("[isolation.vm]")
if not sep:
    head, rest = t, ""
    sep = "\n[isolation.vm]"
m = re.search(r"^\[", rest, re.M)
body, tail = (rest[:m.start()], rest[m.start():]) if m else (rest, "")
lines = [l for l in body.splitlines() if not re.match(r"\s*#?\s*(%s)\s*=" % "|".join(vals), l)]
lines += ['%s = "%s"' % kv for kv in vals.items()]
body = "\n".join(lines).rstrip() + "\n\n"
t = head + sep + body + tail
t = re.sub(r'^backend = "ns"', 'backend = "vm"', t, flags=re.M)
open(cfg, "w").write(t)
PY
echo "Écrit (ancienne version gardée dans $CFG.avant-vm)."
say "Bilan"
"$HERE/bin/koduck" doctor || true
