# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mise en service d'une mise à jour ou redémarrage : ce que le moteur commun (ksocle.appliance, root) demande au moteur des bandes.

`occupation` dit qui se sert des bandes. Pause posée et plus rien d'autre en cours (`geler`) : les paquets iSCSI sont retenus, puis
l'activité est relue ; rien n'a bougé = accord, l'export reste gelé et plus rien ne s'écrit ici ; sinon le gel est levé tout de suite. Le
gel suit la pause (/run/kassette-socle/pause.json) : levée ou expirée, l'export est rétabli dans les secondes, même si ce moteur a été
relancé entre-temps."""
from __future__ import annotations

import json
import os
import threading
import time

from .. import iscsi
from . import ops

PAUSE = os.environ.get('KASSETTE_PAUSE', '/run/kassette-socle/pause.json')
GEL = 3.0                             # le temps qu'un ordre SCSI déjà reçu se termine et se voie
PAS = 2.0
RELEVE = 300                          # relevé périodique de l'activité des bandes
FRAIS = 30                            # relevé récent réutilisé hors bascule : page ouverte dans un navigateur
REFUS = 'update being put into service: try again in a moment'
_verrou = threading.Lock()
_gele = False


def en_pause() -> bool:
    try:
        with open(PAUSE, encoding='utf-8') as f:
            return iscsi._horloge() < float(json.loads(f.read(4096))['fin'])
    except (OSError, ValueError, KeyError, TypeError):
        return False


def gele() -> bool:
    return _gele


def _lever() -> None:
    global _gele
    iscsi.retablir()
    _gele = False


def _bandes(geler: bool) -> list[str]:
    d = iscsi._lire(os.path.join(iscsi._run_dir(), 'iscsi.json'))
    try:
        recent = iscsi._horloge() - float(d['releve']) < FRAIS
    except (KeyError, TypeError, ValueError):
        recent = False
    r = iscsi.releve(frais=geler or not recent)
    if not r['sessions'] or r['calme'] >= iscsi.CALME:
        return []
    return ['bande' if r['calme'] < iscsi.VIF else 'session']


def occupation(geler: bool = False) -> list[str]:
    """Ce qui retient la mise en service : bande, session, ecriture ; vide = accord."""
    global _gele
    with _verrou:
        if _gele and geler:                                  # déjà accordé, rien ne peut avoir bougé
            return []
        if _gele:
            _lever()
        ici = _bandes(geler)
        if not ops.LOCK.acquire(blocking=False):
            return [*ici, 'ecriture']
        try:
            if ici or not geler:
                return ici
            _gele = True                                     # avant de rendre le verrou : plus aucune écriture ensuite
            try:
                iscsi.geler()
                time.sleep(GEL)
                ici = _bandes(True)
            except BaseException:
                _lever()
                raise
            if ici:
                _lever()
            return ici
        finally:
            ops.LOCK.release()


def tour() -> None:
    """Gel sans pause : reste d'une bascule finie ou interrompue, l'export est rétabli."""
    with _verrou:
        if _gele and not en_pause():
            _lever()
            print('pause levée : export iSCSI rétabli', flush=True)


def _boucle() -> None:
    dernier = 0.0
    while True:
        try:
            tour()
            if time.monotonic() - dernier > RELEVE:
                dernier = time.monotonic()
                iscsi.releve()
        except Exception as e:  # noqa: BLE001 - repris au tour suivant
            print(f'export iSCSI : {type(e).__name__} : {e}', flush=True)
        time.sleep(PAS)


def demarrer() -> None:
    global _gele
    _gele = iscsi.pose()
    threading.Thread(target=_boucle, daemon=True, name='occupation').start()
