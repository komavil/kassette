# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bibliothèques et export iSCSI dans la configuration signée de l'appliance : côté service.

Chaque changement est transmis au moteur root, qui en fait une version signée (appliance/kassette_socle/listes.py). Au démarrage,
config.json est seulement comparé : différent, il n'est ni corrigé ni signé ; l'écart est montré sur la page Système immuable, où une
personne garde l'état en service ou remet la version signée."""
from __future__ import annotations

import base64
import json
import logging
import sys
import threading
import urllib.request

from fastapi import HTTPException
from ksocle.appliance.page import Moteur, refus

from . import configfile, crypto, mhvtl
from .api import agent, store
from .model import Config, Secrets

log = logging.getLogger('kassette.listes')
PERIODE = 300
MOTIF = 'bibliothèques changées dans l\'interface'


def de(cfg: Config) -> dict:
    """Ce qui est signé d'une configuration, sans secret ; bibliothèques triées : une seule écriture par état."""
    d = cfg.model_dump(mode='json', include={'iscsi', 'libraries'})
    return {'iscsi': d['iscsi'], 'libraries': sorted(d['libraries'], key=lambda x: x['id'])}


def avec(cfg: Config, v: dict) -> Config:
    return Config.model_validate({**cfg.model_dump(mode='json'), 'iscsi': v['iscsi'], 'libraries': v['libraries']})


def completer(cfg: Config, sec: Secrets) -> list[dict]:
    """Numéros de série attribués, secrets CHAP manquants créés, ceux d'initiateurs retirés effacés. Rend les secrets créés."""
    crees, gardes = [], {}
    for lib in cfg.libraries:
        if not lib.serial:
            lib.serial = mhvtl.serial_prefix(_machine(), lib.id)
        for i in lib.initiators:
            if not i.chap_user:
                continue
            k = f'{lib.id}/{i.iqn}'
            if k not in sec.chap:
                sec.chap[k] = crypto.chap_secret()
                crees.append({'library': lib.name, 'iqn': i.iqn, 'chap_user': i.chap_user, 'secret': sec.chap[k]})
            gardes[k] = sec.chap[k]
    sec.chap = gardes
    return crees


def _machine() -> str:
    try:
        with open('/etc/machine-id') as f:
            return f.read().strip()
    except OSError:
        return ''


# ------------------------------------------------------------------------------------------- commandes du moteur root (compte du service)
def remettre(v: dict) -> dict:
    """Bibliothèques et export d'une version signée remis en service (choix d'une personne). Rien à faire si les données et les fichiers de
    mhVTL y sont déjà. Un client connecté à une bibliothèque changée fait refuser l'ensemble : rien n'est écrit."""
    try:
        cfg = store.load_config()
    except store.FichierAbime:
        cfg = Config()
    try:
        sec = store.load_secrets()
    except store.FichierAbime:
        sec = Secrets()
    ici, voulu = de(cfg), de(avec(cfg, v))
    avant, apres = ({x['id']: x for x in d['libraries']} for d in (ici, voulu))
    ecarts = [f'bibliothèque {avant[i]["name"]} retirée' for i in sorted(avant.keys() - apres.keys())]
    ecarts += [f'bibliothèque {x["name"]} {"remise" if i in avant else "recréée"}' for i, x in apres.items() if avant.get(i) != x]
    ecarts += ['export iSCSI remis'] if ici['iscsi'] != voulu['iscsi'] else []
    neuve = avec(cfg, v)
    ecarts += [f'secret CHAP créé : {c["library"]}, {c["iqn"]}' for c in completer(neuve, sec)]
    d = neuve.model_dump(mode='json')
    if ecarts or not agent.call('conforme', timeout=60, config=d, chap=sec.chap):
        agent.call('apply', timeout=840, config=d, chap=sec.chap)
        store.save_secrets(sec)
        store.save_config(neuve)
    return {'ecarts': ecarts}


def initiale(e: dict) -> dict:
    """Première mise en service : bibliothèques, export et secrets CHAP d'un fichier kassette-config donné au déploiement. Les démons
    démarrent ensuite avec la machine."""
    if e.get('config'):
        t = base64.b64decode(''.join(e['config'].split()), validate=True)
    else:
        if not str(e.get('config_url')).startswith('https://'):
            raise configfile.ConfigFileError('https:// address expected')
        with urllib.request.urlopen(e['config_url'], timeout=30) as r:      # noqa: S310 - https seulement, donnée par l'administrateur
            t = r.read(configfile.MAX_BYTES + 1)
    lu, sec = configfile.parse(t, e.get('passphrase') or None)
    cfg = avec(Config(), de(lu))
    completer(cfg, sec)
    store.save_secrets(sec)
    store.save_config(cfg)
    return de(cfg)


def commande(nom: str) -> int:
    if nom == 'listes':
        r = de(store.load_config())
    else:
        r = (initiale if nom == 'config-initiale' else remettre)(json.loads(sys.stdin.read()))
    print(json.dumps(r, ensure_ascii=False))
    return 0


# ------------------------------------------------------------------------------------------- service
def _differe() -> HTTPException:
    return refus(409, 'bibliothèques différentes de la configuration signée : sur la page Système immuable, les garder ou remettre la '
                 'version signée, puis recommencer', 'libraries differ from the signed configuration: on the Immutable system page, keep '
                 'them or restore the signed version, then try again')


class Enregistreur:
    """`connues` : dernières listes conformes à la version signée ; None tant que les données en diffèrent ou n'ont pas pu être
    comparées. Hors appliance (aucun moteur réglé) : sans effet ; moteur réglé mais arrêté : tout changement est refusé."""

    def __init__(self, moteur: Moteur):
        self.moteur = moteur
        self.connues: dict | None = None
        self.verrou = threading.RLock()
        self.reveil = threading.Event()
        self.arret = threading.Event()

    def comparer(self) -> bool:
        with self.verrou:
            ici = de(store.load_config())
            self.connues = ici if self.moteur.appeler('listes_comparer', listes=ici).get('conforme') else None
            return self.connues is not None

    def exiger(self) -> None:
        """Avant tout changement : ce qui ne pourrait pas être signé est refusé, pas fait à moitié."""
        if self.moteur.chemin and not self.comparer():
            raise _differe()

    def signer(self, motif: str = MOTIF, auteur: str = 'kassette') -> dict:
        """Version signée des listes en service ; HTTPException si le moteur refuse ou ne répond pas."""
        if not self.moteur.chemin:
            return {'inchange': True}
        with self.verrou:
            ici = de(store.load_config())
            if self.connues is None and not self.comparer():
                raise _differe()
            if ici == self.connues:
                return {'inchange': True}
            r = self.moteur.appeler('listes_enregistrer', avant=self.connues, listes=ici, motif=motif[:200], auteur=auteur[:64])
            self.connues = ici
        return r

    def change(self, motif: str, auteur: str) -> None:
        """Après un changement : signé tout de suite ; sinon repris par le fil."""
        try:
            self.signer(motif, auteur)
        except HTTPException as e:
            log.warning('configuration signée non enregistrée : %s', e.detail)
            self.reveil.set()

    def tour(self) -> None:
        try:
            if self.connues is None:
                self.comparer()
            else:
                self.signer()
        except HTTPException as e:
            if e.status_code == 409:                    # version signée changée sans le service (console, page) : relue au tour suivant
                self.connues = None
            log.warning('configuration signée : %s', e.detail)

    def boucle(self) -> None:
        while not self.arret.is_set():
            self.reveil.wait(PERIODE if self.connues is not None else 15)
            self.reveil.clear()
            if self.arret.is_set():
                return
            try:
                self.tour()
            except Exception:  # noqa: BLE001 - fichier illisible… : le fil réessaie
                log.exception('configuration signée')

    def demarrer(self) -> threading.Thread | None:
        """Démarrage du service : comparaison seulement, jamais une version."""
        store.enregistreur = self
        if not self.moteur.chemin:
            return None
        try:
            self.tour()
        except store.FichierAbime as e:
            log.error('%s', e)
        f = threading.Thread(target=self.boucle, daemon=True, name='kassette-listes')
        f.start()
        return f

    def arreter(self) -> None:
        store.enregistreur = None
        self.arret.set()
        self.reveil.set()
