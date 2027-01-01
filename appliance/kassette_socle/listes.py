# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bibliothèques et export iSCSI de kassette dans la configuration signée (root).

Ils vivent dans les données du service. Un fichier modifié hors de l'interface (disque de données monté ailleurs) ouvrirait les
cartouches à un autre initiateur : la version signée porte leur description, jamais un secret CHAP. Le service transmet chaque
changement ; root ne le signe que si les données étaient, juste avant, celles de la version signée. Une différence n'est jamais corrigée
seule : une personne garde l'état en service ou remet la version signée (page Système immuable).

Le détail d'une bibliothèque (génération, codes-barres…) est validé par le service, qui l'interprète ; root n'en contrôle que
l'identifiant, le nom, les initiateurs, la forme et la taille, et refuse tout champ de secret."""
from __future__ import annotations

import ipaddress
import json
import re
import subprocess

from ksocle.appliance import moteur as m
from ksocle.appliance.formats import FormatJson

NOM_BIB = re.compile(r'[a-z][a-z0-9-]{0,30}')
IQN = re.compile(r'(iqn\.\d{4}-\d{2}\.[a-z0-9][a-z0-9.-]*(:[a-z0-9.:_-]+)?|eui\.[0-9a-f]{16}|naa\.([0-9a-f]{16}|[0-9a-f]{32}))')
IQN_BASE = re.compile(r'iqn\.\d{4}-\d{2}\.[a-z0-9][a-z0-9.-]*(:[a-z0-9.:_-]+)?')
PORTAIL = re.compile(r'[0-9A-Fa-f:.\[\]]{2,45}(:[0-9]{1,5})?')
CLE = re.compile(r'[a-z][a-z0-9_]{0,40}')
SECRET = re.compile(r'pass(word|phrase)|secret|token|hash|private|(^|_)key')
CHAMPS = ('iscsi', 'libraries')
BIBLIOTHEQUES_MAX, INITIATEURS_MAX = 9, 32
ENTREE_MAX = 256 << 10
TOTAL_MAX = 3 << 20                                  # le socle refuse au-delà de 4 Mio, identité comprise
ISCSI = {'base_name': None, 'portals': [], 'allowed_networks': []}
PY = ['/usr/bin/python3', '-P', '-s', '-m']


# ============================================================================================== validation
def _forme(v, quoi: str, niveau: int = 0) -> None:
    """Valeurs simples, listes et objets, sans secret ; ValueError sinon."""
    if niveau > 5:
        raise ValueError(f'{quoi} : trop de niveaux')
    if isinstance(v, dict):
        for k, x in v.items():
            if not isinstance(k, str) or not CLE.fullmatch(k):
                raise ValueError(f'{quoi} : champ invalide')
            if SECRET.search(k):
                raise ValueError(f'{quoi} : {k} ne va jamais dans la configuration signée')
            _forme(x, quoi, niveau + 1)
    elif isinstance(v, list):
        for x in v:
            _forme(x, quoi, niveau + 1)
    elif isinstance(v, str):
        if re.search(r'[\x00-\x1f\x7f]', v):
            raise ValueError(f'{quoi} : texte refusé')
    elif not (v is None or isinstance(v, (bool, int))):
        raise ValueError(f'{quoi} : valeur refusée')


def _bibliotheque(x) -> dict:
    if not isinstance(x, dict) or isinstance(x.get('id'), bool) or x.get('id') not in range(10, 100, 10):
        raise ValueError('libraries : identifiant 10 à 90 attendu')
    quoi = f'libraries : {x["id"]}'
    if not NOM_BIB.fullmatch(str(x.get('name') or '')):
        raise ValueError(f'{quoi} : nom invalide')
    if len(json.dumps(x)) > ENTREE_MAX:
        raise ValueError(f'{quoi} trop grande')
    _forme(x, quoi)
    ini = x.get('initiators')
    if not isinstance(ini, list) or len(ini) > INITIATEURS_MAX or any(
            not isinstance(i, dict) or not IQN.fullmatch(str(i.get('iqn') or '')) for i in ini) or not isinstance(x.get('demo_mode'), bool):
        raise ValueError(f'{quoi} : initiateurs invalides')
    return x


def _iscsi(v) -> dict:
    v = ISCSI if v is None else v
    if not isinstance(v, dict) or set(v) - set(ISCSI):
        raise ValueError('iscsi : base_name, portals, allowed_networks attendus')
    b, p, r = v.get('base_name'), v.get('portals') or [], v.get('allowed_networks') or []
    if b is not None and not (isinstance(b, str) and IQN_BASE.fullmatch(b)):
        raise ValueError('iscsi : nom de base invalide')
    if not isinstance(p, list) or len(p) > 8 or any(not isinstance(x, str) or not PORTAIL.fullmatch(x) for x in p):
        raise ValueError('iscsi : portail invalide')
    if not isinstance(r, list) or len(r) > 16 or any(not isinstance(x, str) or '%' in x for x in r):
        raise ValueError('iscsi : réseau autorisé invalide')
    for x in r:
        ipaddress.ip_network(x)
    return {'base_name': b, 'portals': p, 'allowed_networks': r}


def valider(d: dict) -> dict:
    """{iscsi, libraries} validés, bibliothèques triées ; ValueError à la première entrée refusée ou en double."""
    v = d.get('libraries')
    v = [] if v is None else v
    if not isinstance(v, list) or len(v) > BIBLIOTHEQUES_MAX:
        raise ValueError(f'libraries : liste de {BIBLIOTHEQUES_MAX} entrées au plus attendue')
    r = sorted((_bibliotheque(x) for x in v), key=lambda x: x['id'])
    for cle in ('id', 'name'):
        if len({x[cle] for x in r}) != len(r):
            raise ValueError('libraries : bibliothèque en double')
    out = {'iscsi': _iscsi(d.get('iscsi')), 'libraries': r}
    if len(json.dumps(out)) > TOTAL_MAX:
        raise ValueError('bibliothèques : description trop grande pour la configuration signée')
    return out


def listes(d: dict | None) -> dict:
    return valider({k: (d or {}).get(k) for k in CHAMPS})


def _listes_de(a: dict, cle: str) -> dict:
    v = a.get(cle)
    if not isinstance(v, dict) or set(v) != set(CHAMPS):
        raise ValueError(f'{cle} : {", ".join(CHAMPS)} attendus')
    return listes(v)


# ============================================================================================== données du service, lues et écrites sous son compte
def _ctl(cmd: str, entree: dict | None = None, delai: float = 25, reseau: bool = False) -> dict:
    p = m.en_compte([*PY, 'kassette.ctl', cmd], delai, json.dumps(entree) if entree is not None else None, env=m.env_ctl(), reseau=reseau)
    if p.returncode:
        raise RuntimeError((p.stderr or '').strip().split('\n')[-1][-300:] or f'{cmd} : code {p.returncode}')
    try:
        r = json.loads((p.stdout or '').strip().split('\n')[-1])
    except ValueError:
        r = None
    if not isinstance(r, dict):
        raise RuntimeError(f'{cmd} : réponse illisible')
    return r


class FormatKassette(FormatJson):
    """Identité, syslog, langue (communs), bibliothèques et export iSCSI."""

    def valider(self, d) -> dict:
        return {**super().valider(d), **valider(d if isinstance(d, dict) else {})}

    def reels(self, signee: dict | None) -> dict:
        return self.valider({**super().reels(signee), **listes(_ctl('listes'))})

    def revenir(self, courante: dict, ancienne: dict) -> dict:
        """Bibliothèques de l'ancienne version, sans rendre un accès retiré : initiateurs, mode démo, portails et réseaux autorisés
        restent ceux d'aujourd'hui ; une bibliothèque recréée n'est ouverte à personne."""
        ici = {x['id']: x for x in courante['libraries']}
        libs = [{**x, 'initiators': ici.get(x['id'], {}).get('initiators', []), 'demo_mode': ici.get(x['id'], {}).get('demo_mode', False)}
                for x in ancienne['libraries']]
        return {**super().revenir(courante, ancienne), 'iscsi': courante['iscsi'], 'libraries': libs}

    def appliquer(self, d: dict) -> dict:
        """Réglages communs, puis bibliothèques et export si les données ou les fichiers de mhVTL en diffèrent."""
        rep = super().appliquer(d)
        r = _ctl('listes-remettre', listes(d), 900)
        return {**rep, **({'listes': r['ecarts']} if r.get('ecarts') else {})}


# ============================================================================================== actions du moteur root
def _comparer(ici: dict) -> tuple[object, bool]:
    from ksocle.appliance import cycle
    s = cycle.signee()
    return s, s.config is not None and listes(s.config) == ici


def _signer(d: dict, motif: str, auteur: str) -> dict:
    from ksocle.appliance import cycle
    d = m.FORMAT.valider(d)
    r = cycle._enregistrer(d, motif, auteur)
    m.ecrire_json(m.SYSTEME, d)
    return r


def enregistrer(a: dict) -> dict:
    """Changement fait dans l'interface. `avant` : listes que le service avait lues, conformes à la version signée ; sinon les données ont
    bougé hors de l'interface, et signer validerait cette différence."""
    avant, apres = _listes_de(a, 'avant'), _listes_de(a, 'listes')
    s, conforme = _comparer(avant)
    if s.config is None:
        raise m.Refus('aucune configuration signée valable : bibliothèques non enregistrées')
    if not conforme:
        raise m.Refus('bibliothèques différentes de la configuration signée : choisir d\'abord de les garder ou de remettre la version signée')
    if apres == avant:
        return {'n': s.n, 'inchange': True}
    r = _signer({**s.config, **apres}, str(a.get('motif') or 'bibliothèques changées')[:200], m._auteur(a.get('auteur')))
    return {'n': r.get('n')}


def op(action: str, a: dict, confirmer):
    if action == 'listes_comparer':
        s, conforme = _comparer(_listes_de(a, 'listes'))
        return {'etat': s.etat, 'n': s.n, 'conforme': conforme}
    if action == 'listes_enregistrer':
        return enregistrer(a)
    return None


def configuration_initiale(p: dict) -> None:
    """Propriétés config, config_url et passphrase : bibliothèques et export d'un fichier kassette-config, une fois. Le fichier est lu,
    téléchargé et déchiffré sous le compte du service ; la phrase de passe passe par l'entrée standard, jamais en argument."""
    g = lambda k: str(p.get(f'{m.NOM}.{k}') or '').strip()       # noqa: E731
    if not g('config') and not g('config_url'):
        return
    from ksocle.appliance import cycle
    r = _ctl('config-initiale', {'config': g('config'), 'config_url': g('config_url'), 'passphrase': p.get(f'{m.NOM}.passphrase') or ''},
             120, reseau=bool(g('config_url')))
    m.journal(f'fichier de configuration repris : {len(r.get("libraries") or [])} bibliothèque(s)')
    s = cycle.signee()
    if s.config is not None and listes(s.config) != listes(r):
        _signer({**s.config, **listes(r)}, 'fichier de configuration repris au déploiement', m.NOM)


# ============================================================================================== démarrage des bibliothèques
def ctl(commande: str, args: list) -> int | None:
    """`bandotheque` (unité kassette-bandotheque, avant mhVTL) : fichiers de mhVTL refaits depuis les données du service, accès des
    clients limité à ce que porte la version signée ; aucune version valable : export fermé."""
    if commande != 'bandotheque':
        return None
    from ksocle.appliance import cycle
    s = cycle.signee()
    permis = json.dumps(listes(s.config) if s.config is not None else None)
    return subprocess.run([*PY, 'kassette.agent.demarrage'], input=permis, text=True, timeout=900, check=False, env={
        'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C.UTF-8', 'PYTHONPATH': f'{m.APP_DIR}', 'PYTHONDONTWRITEBYTECODE': '1'}).returncode
