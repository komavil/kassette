# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bandes en service, demandées au moteur des bandes (kassette-agent) : une mise en service ou un redémarrage ne coupe jamais une
écriture. Pause posée et plus rien d'autre en cours : le moteur retient les paquets iSCSI, puis regarde une dernière fois
(kassette/iscsi.py) ; il les relâche seul dès que la pause est levée."""
from __future__ import annotations

import json
import os
import socket

from ksocle.appliance import moteur as m

SOCK = os.environ.get('KASSETTE_AGENT_SOCK', '/run/kassette-agent/agent.sock')
DELAI = 120                           # une bibliothèque muette met plusieurs dizaines de secondes à répondre
LIBELLES = {
    'bande': ('bande en cours d\'utilisation par un client iSCSI', 'tape in use by an iSCSI client'),
    'session': ('session iSCSI utilisée il y a moins de 4 heures', 'iSCSI session used less than 4 hours ago'),
    'ecriture': ('action du moteur des bandes en cours', 'tape engine action in progress')}


def demander(op: str, delai: float = DELAI, **args):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(delai)
        s.connect(SOCK)
        s.sendall(json.dumps({'op': op, 'args': args}).encode() + b'\n')
        b = b''
        while not b.endswith(b'\n') and len(b) < 1 << 20 and (x := s.recv(65536)):
            b += x
    r = json.loads(b)
    if not r.get('ok'):
        raise RuntimeError(str(r.get('error'))[:300])
    return r.get('result')


def occupe() -> tuple[list, list]:
    """Erreur : le moteur commun répond « travaux en cours illisibles », rien n'est coupé."""
    from ksocle.appliance import voie
    geler = bool(voie.en_pause()) and not voie.travaux()[0] and not m.maj_en_cours()
    return [LIBELLES[x] for x in demander('occupation', geler=geler)], []


def repond() -> None:
    demander('vivant', 20)
