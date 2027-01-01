# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance immuable kassette : ce qui lui est propre. Le moteur root (configuration signée, premier démarrage, page « Système
immuable », mises en service, console) est commun : ksocle.appliance, jamais recopié ici.

Propre à kassette : bibliothèques et export iSCSI, sans aucun secret, dans la configuration signée (listes.py), et les bandes
qu'un client iSCSI utilise, demandées au moteur des bandes (kassette-agent, root lui aussi)."""
import json
import os

from ksocle.appliance import Travail, declarer

NOM = 'kassette'
ICI = os.path.dirname(os.path.abspath(__file__))


def _travaux() -> dict:
    """Une seule table pour le moteur root et le service : posée à côté de ce fichier par la construction, prise dans les sources ailleurs."""
    for p in (os.path.join(ICI, 'travaux.json'), os.path.join(ICI, '..', '..', 'kassette', 'travaux.json')):
        if os.path.isfile(p):
            with open(p, encoding='utf-8') as f:
                return {n: Travail(**t) for n, t in json.load(f).items()}
    raise FileNotFoundError('travaux.json')


def _format():
    from .listes import FormatKassette
    return FormatKassette(NOM)


def _op(action: str, a: dict, confirmer):
    from . import listes
    return listes.op(action, a, confirmer)


def _ctl(commande: str, args: list) -> int | None:
    from . import listes
    return listes.ctl(commande, args)


def _deploiement(proprietes: dict, adresse: str | None) -> None:
    from . import listes
    listes.configuration_initiale(proprietes)


def _occupe(complet: bool) -> tuple[list, list]:
    from . import bandes
    return bandes.occupe()


def _sante() -> None:
    from . import bandes
    bandes.repond()


declarer(
    nom=NOM, uid=950, depot='komavil/kassette', paquet='kassette', var_donnees='KASSETTE_STATE',
    travaux=_travaux(), intouchables=('restauration',), format=_format, ctl=_ctl, occupe=_occupe, sante_plus=_sante, unites=('kassette-agent.service',),
    actions=('listes_comparer', 'listes_enregistrer'), op=_op, deploiement=_deploiement,
    ecarts={'soft-reboot': 'le noyau garderait les cibles iSCSI pendant que leurs services seraient arrêtés',
            'kassette-bandotheque.service': 'l\'arrêter couperait l\'export iSCSI ; laissée en marche'},
    # bibliothèques, cartouches et export vivent avec les données : gardés par une réinitialisation des réglages
    setup_plus=(
        {'cle': 'config', 'motif': r'^[A-Za-z0-9+/=\s]{1,4000000}$', 'secret': False},
        {'cle': 'config_url', 'motif': r'^https://[^\s\x00-\x1f]{1,2040}$', 'secret': False},
        {'cle': 'passphrase', 'motif': r'^[^\x00-\x1f]{1,1024}$', 'secret': True}),
    assouplir={
        'RestrictAddressFamilies': ('AF_UNIX AF_INET AF_INET6 AF_NETLINK', 'smbclient (sauvegarde vers SMB) liste les cartes réseau par netlink'),
        'ExecPaths': ('/usr/bin/python3 /usr/bin/python3.13 /usr/bin/env /usr/bin/dpkg-query /usr/bin/smbclient /usr/bin/ssh /usr/bin/sftp '
                      '/usr/bin/sshpass /usr/bin/ssh-keyscan /usr/lib /lib -/lib64',
                      'sauvegarde de l\'application : smbclient (SMB), ssh, sftp, sshpass et ssh-keyscan (SFTP) ; env : commandes du moteur '
                      'root sous le compte du service')})
