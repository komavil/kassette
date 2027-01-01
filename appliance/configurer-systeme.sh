#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Réglages de l'image de kassette, exécutés dans la racine de construction (chroot, socle dessous) par build-appli.sh.
# Tout ce qui est écrit ici part dans l'image de kassette. Les fichiers du socle qu'elle remplace sont ceux de socle/repris ; nom,
# fuseau, réseau et /etc/hosts viennent de la configuration signée, appliquée à chaque démarrage (kassette-socle-config).
set -e
export LC_ALL=C.UTF-8
chown -R root:root /usr/lib/kassette /usr/lib/kassette-socle /etc/nftables.conf
chmod -R u=rwX,go=rX /usr/lib/kassette /usr/lib/kassette-socle
chmod 644 /etc/nftables.conf
systemd-sysusers /usr/lib/sysusers.d/00-kassette.conf
[ "$(id -u kassette):$(id -g kassette)" = 950:950 ] || { echo "kassette : uid/gid 950 attendus" >&2; exit 1; }
# état de l'appli (persistant : disque de données, SOCLE_PERSISTE) ; droits remis à chaque démarrage par kassette-premier
mkdir -p /etc/kassette /var/lib/kassette /var/lib/kassette-coupure
chmod 700 /etc/kassette /var/lib/kassette-coupure
chmod 755 /var/lib/kassette
# modules du noyau : mhVTL par TCMU, cible iSCSI, boucle locale
mkdir -p /etc/modules-load.d
printf 'target_core_user\ntcm_loop\niscsi_target_mod\n' > /etc/modules-load.d/kassette.conf
# mhvtl-fabrics est le seul auteur de la configuration LIO
systemctl mask rtslib-fb-targetctl.service
# mhVTL démarre par mhvtl.target : l'ancien script ne sert qu'à faire parler systemd à chaque démarrage
rm -f /etc/init.d/mhvtl /etc/rc?.d/[SK][0-9][0-9]mhvtl
# dossier que la cible du noyau ouvre à son chargement (« db_root: cannot open »)
mkdir -p /etc/target
# unités communes (service, moteur root, configuration, coupure sur faille) fabriquées par ksocle : la commande rend celles à activer
UNITES="$(kassette-ctl unites /etc/systemd/system)"
systemctl enable $UNITES nftables.service kassette-agent.service kassette-bandotheque.service kassette-libraries.service mhvtl.target
chown root:root /etc/systemd/system/kassette*
chmod 644 /etc/systemd/system/kassette*.service /etc/systemd/system/kassette*.path /etc/systemd/system/kassette*.timer
# bannière : le détail (adresse, empreinte, compte, code de premier accès) est écrit par kassette-premier ; sans numéro de version : /etc
# n'est pas remplacé par la voie « services »
printf '\nkassette \\l\n' > /etc/issue
mkdir -p /etc/issue.d
printf '\nInterface : https://\\4/\n\n' > /etc/issue.d/kassette.issue
# la commande mt reste celle du socle (le paquet mt-st la détourne)
update-alternatives --set mt "$(update-alternatives --list mt | grep gnu)"
