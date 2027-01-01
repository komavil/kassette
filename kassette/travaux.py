# SPDX-License-Identifier: AGPL-3.0-or-later
"""Travaux du service : annonce et pause de ksocle.appliance.travaux. En plus ici, un travail qui finit par relancer le service (certificat,
restauration) n'en interrompt pas un autre : `seul`."""
from __future__ import annotations

import contextlib
import itertools
import json
import os
import threading
import time

from ksocle.admin.messages import MESSAGES, Refus
from ksocle.appliance import travaux as commun

with open(os.path.join(os.path.dirname(__file__), 'travaux.json'), encoding='utf-8') as _f:
    TRAVAUX = json.load(_f)                         # la même table sert au moteur root (appliance/kassette_socle)
MESSAGES['travaux.pause'] = commun.MESSAGE
MESSAGES['travaux.occupe'] = ('Travail en cours ({noms}) : le service doit redémarrer, attendre la fin.',
                              'Work in progress ({names}): the service has to restart, wait until it ends.')
demarrer, en_pause = commun.demarrer, commun.en_pause
_verrou = threading.Lock()
_numeros = itertools.count(1)
_ici: dict[int, tuple[str, float, bool]] = {}       # numéro -> nom, début, seul


def ouvrir(nom: str, seul: bool = False):
    """Annonce un travail ; rend ce qui le termine, appelable d'un autre fil. Refus 503 pendant une mise en service, 409 si l'un des deux
    travaux relance le service. Travail plus long que sa durée prévue : tenu pour bloqué, il ne retient plus les autres."""
    if nom not in TRAVAUX:
        raise ValueError(nom)
    annonce, n = commun.ouvrir(nom), next(_numeros)
    try:
        with _verrou:
            t = time.monotonic()
            autres = sorted({x for x, debut, s in _ici.values() if (seul or s) and t - debut < TRAVAUX[x]['duree']})
            if autres:
                raise Refus(409, 'travaux.occupe', noms=', '.join(TRAVAUX[x]['fr'] for x in autres),
                            names=', '.join(TRAVAUX[x]['en'] for x in autres))
            _ici[n] = (nom, t, seul)
    except BaseException:
        annonce.fermer()
        raise

    def fermer():
        _ici.pop(n, None)
        annonce.fermer()
    return fermer


@contextlib.contextmanager
def en_cours(nom: str, seul: bool = False):
    fermer = ouvrir(nom, seul)
    try:
        yield
    finally:
        fermer()
