#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# kassette « système immuable » à deux images : ce script construit l'image de l'APPLI (kassette et ksocle figé, mhVTL,
# paquets Debian propres à kassette), superposée au démarrage à l'image du SOCLE, commune à toutes les appliances et
# construite à part (appliance/socle-immuable/construction/build-socle.sh). Documentation : docs/systeme-immuable.md.
#
# mhVTL (GPL-2.0) est construit depuis le source livré (build/sources/mhvtl-*.tar.gz, aussi servi par l'appliance), dans
# un atelier jetable (appliance/modules-mhvtl.sh) : aucun compilateur n'entre dans l'image, rien n'est compilé sur
# l'appliance. Son module noyau n'est chargeable que par le noyau pour lequel il a été compilé : l'image porte celui du
# socle de construction et celui du socle précédent, et son manifeste n'accepte que ces noyaux-là.
#
# Usage (root, via sudo : la signature se fait sous le compte appelant) :
#   sudo appliance/build-appli.sh image <version> --socle DIR [--socle-precedent DIR] {--signature GNUPGHOME | --sans-signature}
#                                 [--out DIR]
#       → dist/appli-<v>/ : kassette_<v>_<uuid>.appli.raw, .appli-verity.raw, kassette_<v>.manifeste(.sig), couche.env,
#         paquets-kassette-<v>.txt
#       --socle-precedent  socle d'avant : demandé dès le deuxième socle publié (l'appli se met à jour avant lui)
#       --sans-signature   manifeste signé plus tard
#       --cles-essai DIR   essai (flux GitHub sans secret) : kassette.gpg et socle.gpg de DIR, clés publiques jetables, remplacent celles
#                          du dépôt ; livrables nommés kassette-essai-…, avec ESSAI.txt, jamais à publier
#       --phrase-fd N      phrase de passe de la clé lue (une ligne) sur le descripteur N au lieu du clavier (0 avec sudo)
#   sudo appliance/build-appli.sh livrables <version> --socle DIR [--appli DIR] {--signature GNUPGHOME | --sans-signature}
#                                 [--out DIR] [--formats iso,ova,usb]
#       livrables assemblés à partir des deux images signées, sans rien reconstruire → dist/livrables-<v>/ :
#         kassette-<v>.ova                    VM EFI : disque système 8 Gio + disque de données 100 Gio (à la demande)
#         kassette-<v>-amd64.iso              installation EFI (serveur physique, Proxmox VE, Hyper-V, KVM, XCP-ng)
#         kassette-<v>-usb-amd64.img.xz       (format usb) appliance complète sur clé USB
#         kassette-<v>-usb-arm64.img.xz       socle arm64 : ce seul livrable (Raspberry Pi), avec --formats usb
#         SHA256SUMS(.gpg)
# Entre les deux : paire (socle, appli) ajoutée à dist/appli-<v>/kassette.paires par
# appliance/socle-immuable/outils/paires.py, puis signée ; refus des livrables sans elle.
# Paquets hôtes : mmdebstrap squashfs-tools zstd fdisk dosfstools e2fsprogs xorriso mtools qemu-utils xz-utils gnupg
# kmod git
set -euo pipefail
umask 022
ICI="$(cd "$(dirname "$0")" && pwd)"
RACINE="$(cd "$ICI/.." && pwd)"
SOCLE="$ICI/socle-immuable"
CLE="$ICI/socle/kassette-publication.gpg"
CLE_SOCLE="$ICI/socle/socle-publication.gpg"
ETAPE="${1:-}"
case "$ETAPE" in image|livrables) shift ;; *) echo "usage : $0 image|livrables <version> …" >&2; exit 2 ;; esac
V="${1:?version attendue (ex. 0.5.2)}"; shift
[[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc))?$ ]] || { echo "version x.y.z ou x.y.z-alpha attendue" >&2; exit 2; }
SIGN="" SANS=0 PHRASE_FD="" OUT="" DSOCLE="" PREC="" DAPPLI="" FORMATS=iso,ova,usb ESSAI=""
while [ $# -gt 0 ]; do
  case "$1" in
    --signature) SIGN="$2"; shift 2 ;;
    --sans-signature) SANS=1; shift ;;
    --phrase-fd) PHRASE_FD="$2"; shift 2 ;;
    --socle) DSOCLE="$2"; shift 2 ;;
    --socle-precedent) PREC="$2"; shift 2 ;;
    --appli) DAPPLI="$2"; shift 2 ;;
    --formats) FORMATS="$2"; shift 2 ;;
    --cles-essai) ESSAI="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
done
# construction d'essai : clés jetables à la place des clés de publication ; contrôles de signature inchangés
[ -z "$ESSAI" ] || { ESSAI="$(cd "$ESSAI" && pwd)"; CLE="$ESSAI/kassette.gpg"; CLE_SOCLE="$ESSAI/socle.gpg"; }
[ "$(id -u)" = 0 ] || { echo "à lancer en root (sudo)" >&2; exit 1; }
[ -n "${SUDO_USER:-}" ] || { echo "lancer par sudo (signature sous le compte appelant)" >&2; exit 1; }
[ "$SANS" = 1 ] || [ -d "$SIGN" ] || { echo "--signature <GNUPGHOME> requis (clé de signature des images, hors dépôt)" >&2; exit 2; }
[ -f "$DSOCLE/socle.env" ] || { echo "--socle <dossier des fichiers publiés du socle> requis" >&2; exit 2; }
# les accès sont gardés dans le socle (sceau « acces », 0.0.2) : sur un socle d'avant, l'interface resterait fermée
for d in "$DSOCLE" ${PREC:+"$PREC"}; do
  sv="$(sed -n 's/^VERSION=//p' "$d/socle.env" | head -1 | tr -d '"')"
  [ "$(printf '%s\n' 0.0.2 "$sv" | sort -V | head -1)" = 0.0.2 ] || { echo "socle $sv ($d) : socle 0.0.2 au moins requis" >&2; exit 2; }
done
# architecture : celle du socle (amd64, ou arm64 pour Raspberry Pi : image USB seule)
ARCH="$(sed -n 's/^ARCH=//p' "$DSOCLE/socle.env" | tr -d '"')"; ARCH="${ARCH:-amd64}"
case "$ARCH" in amd64) SUFFIXE="" ;; arm64) SUFFIXE="-arm64" ;; *) echo "architecture du socle inconnue : $ARCH" >&2; exit 2 ;; esac
[ -x "$SOCLE/construction/construire-couche.sh" ] || { echo "socle absent : $SOCLE" >&2; exit 1; }
[ -s "$CLE" ] || { echo "clé publique absente : appliance/socle/kassette-publication.gpg" >&2; exit 1; }
[ -s "$CLE_SOCLE" ] || { echo "clé publique du socle absente : appliance/socle/socle-publication.gpg" >&2; exit 1; }
# clé protégée par une phrase de passe (demandée ici, jamais passée en argument)
PHRASE=""
if [ -n "$PHRASE_FD" ]; then
  [[ "$PHRASE_FD" =~ ^[0-9]$ ]] || { echo "--phrase-fd : descripteur 0 à 9 attendu" >&2; exit 2; }
  IFS= read -r PHRASE <&"$PHRASE_FD" || true
  [ -n "$PHRASE" ] || { echo "--phrase-fd $PHRASE_FD : aucune phrase de passe lue" >&2; exit 2; }
  exec </dev/null
fi
gpg_signer() {   # $1 = fichier, $2 = signature ; phrase de passe au clavier, ou par un tube (--phrase-fd)
  if [ -n "$PHRASE" ]; then
    runuser -u "$SUDO_USER" -- gpg --homedir "$SIGN" --batch --yes --pinentry-mode loopback --passphrase-fd 3 \
      --detach-sign --output "$2" "$1" 3< <(printf '%s\n' "$PHRASE")
  else
    runuser -u "$SUDO_USER" -- gpg --homedir "$SIGN" --yes --pinentry-mode loopback --detach-sign --output "$2" "$1"
  fi
}
signer() {   # $1 = fichier, $2 = signature
  gpg_signer "$1" "$2"
  gpgv --keyring "$CLE" "$2" "$1"
}

if [ "$ETAPE" = livrables ]; then
  A="${DAPPLI:-$RACINE/dist/appli-$V}"
  OUT="${OUT:-$RACINE/dist/livrables-$V}"
  for f in "kassette_$V.manifeste" "kassette_$V.manifeste.sig" kassette.paires kassette.paires.sig; do
    [ -s "$A/$f" ] || { echo "$A/$f absent (image signée et paire validée requises)" >&2; exit 1; }
  done
  PAIRE="$(sed -n 's/^VERSION=//p' "$DSOCLE/socle.env" | head -1):$V"
  grep -qx "COURANTE=$PAIRE" "$A/kassette.paires" || { echo "kassette.paires : la paire courante n'est pas $PAIRE" >&2; exit 1; }
  install -d "$OUT"
  "$SOCLE/construction/construire.sh" assembler --socle "$DSOCLE" --cle-socle "$CLE_SOCLE" --appli "$A" --sortie "$OUT" --formats "$FORMATS" \
    --ovf "$ICI/ovf.py" --disque-go 8 --donnees-go 100 --usb-go 16
  mv "$OUT/kassette-$V$SUFFIXE.SHA256SUMS" "$OUT/SHA256SUMS"
  # page qui prépare le fichier de setup : publiée avec l'ISO et l'OVA, sous les mêmes empreintes signées
  python3 -I "$RACINE/kassette/_vendor/ksocle/page_setup/generer.py" "$ICI/setup/setup.json" --version "$V" --sortie "$OUT/kassette-setup.html"
  (cd "$OUT" && sha256sum kassette-setup.html >> SHA256SUMS)
  if [ -n "$ESSAI" ]; then
    printf '%s\n' "Construction d'essai : images signées par des clés jetables. Ne pas publier, ne pas garder en service :" \
      "aucune mise à jour publiée ne sera acceptée par cette appliance." > "$OUT/ESSAI.txt"
    for f in "$OUT/kassette-"*; do mv "$f" "$OUT/kassette-essai-${f##*/kassette-}"; done
    sed -i 's/  kassette-/  kassette-essai-/' "$OUT/SHA256SUMS"
    (cd "$OUT" && sha256sum --quiet -c SHA256SUMS)
  fi
  chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
  [ "$SANS" = 1 ] || signer "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.gpg"
  chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
  cat "$OUT/SHA256SUMS"
  exit 0
fi

for c in mmdebstrap mksquashfs zstd gpg gpgv modinfo git; do
  command -v "$c" >/dev/null || { echo "$c absent (voir les paquets hôtes en tête du script)" >&2; exit 1; }
done
PV="$(python3 -I -c 'import re,sys; print(re.search(r"__version__ = \"([^\"]+)\"", open(sys.argv[1]).read()).group(1))' "$RACINE/kassette/__init__.py")"
[ "$PV" = "$V" ] || { echo "version $V différente de celle du paquet ($PV, kassette/__init__.py)" >&2; exit 2; }
KSOCLE="$(sed -n '1s/^ksocle-\([0-9.]*\)-py3-none-any\.whl$/\1/p' "$RACINE/kassette/_vendor/KSOCLE")"
[[ "$KSOCLE" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version de ksocle illisible (kassette/_vendor/KSOCLE)" >&2; exit 2; }
MHVTL_SRC="$(ls "$RACINE"/build/sources/mhvtl-*.tar.gz 2>/dev/null | sort -V | tail -1)" || true
[ -f "$MHVTL_SRC" ] || { echo "source de mhVTL absent de build/sources/" >&2; exit 1; }
OUT="${OUT:-$RACINE/dist/appli-$V}"
BUILD="${KASSETTE_BUILD_DIR:-/var/tmp/kassette-appli}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$RACINE" log -1 --format=%ct 2>/dev/null || date +%s)}"
# provenance : l'image signée contient exactement le commit annoncé
COMMIT="$(git -C "$RACINE" rev-parse --short=12 HEAD 2>/dev/null)" || { echo "dépôt git requis (provenance de l'image)" >&2; exit 2; }
SALE="$(git -C "$RACINE" status --porcelain --untracked-files=all -- kassette appliance docs tools tests LICENSE README.md CHANGELOG.md)"
[ -z "$SALE" ] || { printf 'modifications non commitées (commiter ou retirer avant de construire) :\n%s\n' "$SALE" >&2; exit 2; }

# dossier de travail root 0700 : ni lien, ni dossier créé d'avance par un autre compte (/var/tmp est partagé)
[ ! -L "$BUILD" ] || { echo "$BUILD : lien symbolique refusé" >&2; exit 1; }
[ ! -e "$BUILD" ] || [ "$(stat -c %u "$BUILD")" = 0 ] || { echo "$BUILD : appartient à un autre compte, refusé" >&2; exit 1; }
install -d -m 0700 -o root -g root "$BUILD"
[ ! -L "$BUILD" ] && [ "$(stat -c %u:%a "$BUILD")" = "0:700" ] || { echo "$BUILD : dossier root 0700 attendu" >&2; exit 1; }
install -d "$OUT"
OUT="$(cd "$OUT" && pwd)"
W="$(mktemp -d "$BUILD/appli.XXXXXX")"
C="$W/couche"
R="$C/racine"
FINI=""
nettoyer() {
  set +e
  "$SOCLE/construction/construire-couche.sh" demonter --travail "$C"
  if [ -n "$FINI" ]; then rm -rf --one-file-system "$W"; else echo "échec : dossier de travail conservé pour diagnostic dans $W" >&2; fi
}
trap nettoyer EXIT
install -d "$C" "$W/source" "$W/atelier" "$W/mhvtl"

# moteur commun pris dans ksocle, jamais recopié ici ; crochets du socle tous déclarés
(cd "$RACINE/kassette/_vendor" && python3 -B -P -s -c 'import sys; sys.path.insert(0, "."); from ksocle.appliance import controle; sys.exit(controle.main(sys.argv[1:]))' "$RACINE") || exit 1

echo "== kassette $V, commit $COMMIT (code servi aussi par l'appliance : AGPL-3.0 § 13, page « À propos »)"
E="$W/stage/kassette"
install -d "$E"
git -c safe.directory="$RACINE" -C "$RACINE" archive --format=tar HEAD -- kassette appliance docs tools tests LICENSE README.md CHANGELOG.md \
  | tar -x --no-same-owner -C "$E"
# sources servies au public : sans les fichiers que .publication-ignore garde internes (absent de la copie publique)
if [ -f "$RACINE/.publication-ignore" ]; then
  git -c safe.directory="$RACINE" -C "$RACINE" ls-files -z -ci --exclude-from=.publication-ignore | (cd "$E" && xargs -0r rm -f --)
fi
[ -z "$(find "$E" ! -type f ! -type d -print -quit)" ] || { echo "sources : lien ou fichier spécial refusé" >&2; exit 1; }
echo "$COMMIT" > "$E/COMMIT"
echo "$V" > "$E/VERSION"
printf '{"version": "%s", "built": "%s", "edition": "immuable"}\n' "$V" "$(date -u -d "@$SOURCE_DATE_EPOCH" +%F)" > "$E/appliance.json"
# déclaration de l'appliance et sa table des travaux, celle que lit aussi le service
D="$W/stage/kassette-socle"
install -d "$D"
cp -r "$E/appliance/kassette_socle" "$D/kassette_socle"
cp "$E/kassette/travaux.json" "$D/kassette_socle/travaux.json"
chmod -R u=rwX,go=rX "$W/stage"

echo "== mhVTL : paquets, et module pour le noyau exact de chaque socle accepté (atelier jetable)"
cp "$MHVTL_SRC" "$W/source/"
"$SOCLE/construction/compiler-modules.sh" --socle "$DSOCLE" ${PREC:+--socle-precedent "$PREC"} --cle-socle "$CLE_SOCLE" \
  --recette "$ICI/modules-mhvtl.sh" --source "$W/source" --travail "$W/atelier" --sortie "$W/mhvtl"

echo "== paquets Debian de kassette et mhVTL, sur l'image du socle"
"$SOCLE/construction/construire-couche.sh" monter --socle "$DSOCLE" --travail "$C" --cle-socle "$CLE_SOCLE"
# comptes à identifiants fixes avant tout paquet : ceux-ci trouvent leurs comptes déjà créés
install -m 0644 "$ICI/sysusers.d/00-kassette.conf" "$R/usr/lib/sysusers.d/00-kassette.conf"
chroot "$R" systemd-sysusers /usr/lib/sysusers.d/00-kassette.conf
install -d "$R/tmp/paquets"
install -m 0644 "$W"/mhvtl/paquets/*.deb "$R/tmp/paquets/"
# seulement ce que le socle n'a pas (il fournit fastapi, uvicorn, PyYAML, qrcode, cryptography, rsyslog, nftables…)
PAQUETS="python3-ldap3 python3-jwt python3-httpx python3-zstandard mtx mt-st sg3-utils lsscsi libtcmu2 smbclient libnfs14 sshpass \
openssh-client targetcli-fb"
chroot "$R" env DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 sh -c \
  'apt-get install -y --no-install-recommends '"$PAQUETS"' /tmp/paquets/*.deb'
rm -rf "$R/tmp/paquets"

echo "== modules noyau"
"$SOCLE/construction/construire-couche.sh" modules --travail "$C" --depuis "$W/mhvtl" ${PREC:+--socle-precedent "$PREC"}

echo "== kassette dans l'image"
cp -a "$E" "$R/usr/lib/kassette"
cp -a "$D" "$R/usr/lib/kassette-socle"
install -m 0755 "$ICI/kassette-ctl" "$R/usr/sbin/kassette-ctl"
install -m 0644 "$ICI/nftables.conf" "$R/etc/nftables.conf"
install -m 0644 "$ICI"/systemd/*.service "$R/etc/systemd/system/"
# source de mhVTL (GPL-2.0), servi par l'appliance
install -D -m 0644 "$MHVTL_SRC" "$R/usr/share/kassette/sources/$(basename "$MHVTL_SRC")"
# export iSCSI : fabrics.conf est sur le disque de données, kassette-bandotheque le récrit ; si elle échoue, rien n'est exporté
install -d "$R/etc/systemd/system/mhvtl-fabrics.service.d"
printf '[Unit]\nRequires=kassette-bandotheque.service\nAfter=kassette-bandotheque.service\n' > "$R/etc/systemd/system/mhvtl-fabrics.service.d/kassette.conf"
# résolution de noms locale seulement : ni LLMNR ni mDNS (5355, 5353), absents du tableau des ports
install -d "$R/etc/systemd/resolved.conf.d"
printf '[Resolve]\nLLMNR=no\nMulticastDNS=no\n' > "$R/etc/systemd/resolved.conf.d/kassette.conf"
# logo, nom et couleur de l'appli à l'écran de la machine (outils/ecran-appli.py du socle)
for i in demarrage accueil nom couleur; do install -D -m 0644 "$ICI/ecran/$i.png" "$R/usr/share/plymouth/themes/socle/$i.png"; done
sed "s/@VERSION@/$V/" "$ICI/socle/app.conf" | install -m 0644 /dev/stdin "$R/usr/lib/socle-immuable/app.conf"
# failles connues examinées une par une (page Sécurité, KASSETTE_VEX)
install -D -m 0644 "$ICI/vex.cdx.json" "$R/usr/share/kassette/vex.cdx.json"
install -m 0755 "$ICI/configurer-systeme.sh" "$R/tmp/configurer-systeme.sh"
chroot "$R" sh /tmp/configurer-systeme.sh
rm -f "$R/tmp/configurer-systeme.sh"

echo "== contrôles bloquants de l'image"
RESTE="$(chroot "$R" dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' | grep -E '^ii +((unattended-upgrades|chrony|ifupdown|gcc|g\+\+|cpp|binutils|make|dpkg-dev|libc6-dev|linux-libc-dev|dkms|build-essential|libtool|autoconf|automake|mhvtl-dkms)(-[0-9.]+)?(-(x86-64|aarch64)-linux-gnu)?|linux-headers(-.*)?)$' || true)"
[ -z "$RESTE" ] || { echo "paquets interdits dans l'image : $RESTE" >&2; exit 1; }
for f in /usr/bin/login /usr/bin/sudo /etc/pam.d/login /usr/sbin/kassette-ctl /usr/bin/mhvtl-fabrics /usr/libexec/mhvtl/mhvtl_tcmu_handler \
         /usr/sbin/mtx /usr/bin/smbclient /usr/bin/sftp /usr/bin/sshpass /usr/sbin/nft /usr/sbin/rsyslogd /usr/sbin/ip \
         /usr/lib/kassette/kassette/travaux.json /usr/lib/kassette/LICENSE /usr/lib/kassette/kassette/_vendor/ksocle/appliance/moteur.py \
         /usr/lib/kassette-socle/kassette_socle/__init__.py /usr/lib/kassette-socle/kassette_socle/travaux.json /usr/lib/socle-immuable/socle.py; do
  chroot "$R" test -e "$f" || { echo "image : $f absent" >&2; exit 1; }
done
[ "$(chroot "$R" id -u kassette):$(chroot "$R" id -g kassette)" = 950:950 ] || { echo "compte kassette : 950 attendu" >&2; exit 1; }
# durcissement du service (jamais affaibli sans le voir ici)
for l in User=kassette NoNewPrivileges=yes ProtectSystem=strict "NoExecPaths=/ -/usr/lib/klibc" PrivateTmp=yes RestrictSUIDSGID=yes \
         CapabilityBoundingSet= SystemCallFilter=@system-service MemoryDenyWriteExecute=yes Requires=nftables.service; do
  grep -qx "$l" "$R/etc/systemd/system/kassette.service" || { echo "kassette.service : $l absent" >&2; exit 1; }
done
# code de l'appli importable avec les paquets de l'image, sous le compte du service
chroot "$R" /bin/sh -c 'd=$(mktemp -d) && chown kassette "$d" && cd / && runuser -u kassette -- env KASSETTE_STATE="$d" PYTHONPATH=/usr/lib/kassette python3 -P -s -B \
  -c "import kassette, kassette.main, kassette.ctl, kassette.agent.server, kassette.agent.demarrage; print(kassette.__version__)"; rm -rf "$d"' \
  | grep -qx "$V" || { echo "image : kassette $V non importable" >&2; exit 1; }
# bibliothèque commune embarquée : chaque fichier identique à celui de la roue publiée (RECORD)
chroot "$R" python3 -B -P -c 'import sys; sys.path.insert(0, "/usr/lib/kassette/kassette/_vendor"); import ksocle; r = ksocle.integrite(); sys.exit(0 if r["ok"] else str(r["ecarts"])[:500])' \
  || { echo "image : ksocle différent de la roue publiée" >&2; exit 1; }
chroot "$R" /usr/sbin/kassette-ctl version | grep -qxF "$V" || { echo "image : kassette-ctl ne rend pas la version $V" >&2; exit 1; }
[ -z "$(ls -A "$R/etc/ssh" 2>/dev/null | grep ssh_host_ || true)" ] || { echo "clé d'hôte SSH dans l'image" >&2; exit 1; }
# aucun exécutable setuid ou setgid ajouté au socle
SUID="$(find "$C/haut" -xdev -type f -perm /6000 2>/dev/null || true)"
[ -z "$SUID" ] || { echo "exécutable setuid ajouté : $SUID" >&2; exit 1; }
[ ! -s "$R/etc/machine-id" ] || { echo "machine-id non vide" >&2; exit 1; }
chroot "$R" systemctl is-enabled kassette.service kassette-premier.service kassette-socle.service kassette-socle-config.service \
  kassette-agent.service kassette-bandotheque.service kassette-libraries.service mhvtl.target nftables.service \
  socle-sain.service socle-integrite.timer >/dev/null
for u in apt-daily.timer apt-daily-upgrade.timer rtslib-fb-targetctl.service; do
  [ "$(chroot "$R" systemctl is-enabled "$u" 2>/dev/null || true)" != enabled ] || { echo "$u activé" >&2; exit 1; }
done
chroot "$R" nft -c -f /etc/nftables.conf || { echo "nftables.conf refusé par nft" >&2; exit 1; }

echo "== image, empreinte, manifeste"
"$SOCLE/construction/construire-couche.sh" finir --travail "$C" --app kassette --label KASSET --version "$V" --ksocle "$KSOCLE" \
  --sortie "$OUT" --repris "$ICI/socle/repris" --cle-socle "$CLE_SOCLE" ${PREC:+--socle-precedent "$PREC"}
grep -q '^NOYAU=' "$OUT/kassette_$V.manifeste" || { echo "manifeste sans noyau : modules de mhVTL absents" >&2; exit 1; }
chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
if [ "$SANS" = 1 ]; then echo "manifeste NON SIGNÉ (--sans-signature)"
else signer "$OUT/kassette_$V.manifeste" "$OUT/kassette_$V.manifeste.sig"; fi
FINI=1
ls -la "$OUT"
