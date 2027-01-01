#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# mhVTL (GPL-2.0) construit depuis le source livré avec kassette, dans l'atelier jetable de
# socle-immuable/construction/compiler-modules.sh (recette) :
#   preparer   outils de construction, puis paquets mhvtl (outils, démons) et mhvtl-tcmu (moteur TCMU, export iSCSI)
#              déposés dans /sortie/paquets
#   compiler   module mhvtl.ko pour le noyau $KVER, déposé dans $SORTIE ; appelé une fois par noyau
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8
S=/root/mhvtl
case "${1:-}" in
  preparer)
    apt-get install -y --no-install-recommends debhelper dh-dkms zlib1g-dev liblz4-dev libzstd-dev libssl-dev pkg-config \
      systemd-dev libudev-dev fakeroot libtcmu2
    rm -rf "$S"; install -d "$S/src" /sortie/paquets
    tar -C "$S/src" --strip-components=1 -xzf "$(ls /source/mhvtl-*.tar.gz | sort -V | tail -1)"
    cd "$S/src"
    dpkg-buildpackage -b -us -uc -j"$(nproc)" > "$S/paquets.log" 2>&1 || { tail -60 "$S/paquets.log"; exit 1; }
    A="$(dpkg --print-architecture)"
    install -m 0644 "$S"/mhvtl_*_"$A".deb "$S"/mhvtl-tcmu_*_"$A".deb /sortie/paquets/
    ;;
  compiler)
    # copie propre du source : aucun objet d'un autre noyau ni du paquet
    rm -rf "$S/noyau"; install -d "$S/noyau"
    tar -C "$S/noyau" --strip-components=1 -xzf "$(ls /source/mhvtl-*.tar.gz | sort -V | tail -1)"
    # config.sh de mhVTL lit les en-têtes communs par le lien « source », voisin de « build » (Debian les livre en deux paquets)
    make -C "$S/noyau/kernel" V="$KVER" KDIR="/lib/modules/$KVER/build" mhvtl.ko > "$S/module-$KVER.log" 2>&1 \
      || { tail -60 "$S/module-$KVER.log"; exit 1; }
    install -m 0644 "$S/noyau/kernel/mhvtl.ko" "$SORTIE/mhvtl.ko"
    ;;
  *) echo "usage : $0 preparer|compiler" >&2; exit 2 ;;
esac
