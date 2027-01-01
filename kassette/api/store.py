# SPDX-License-Identifier: AGPL-3.0-or-later
"""État du service (fichiers sous /var/lib/kassette/data).

- config.json : document kassette-config sans secrets (0640) ; secrets.json : secrets CHAP (0600) ;
- kassette.sqlite et secrets/ : administration commune (ksocle.admin) : comptes, jetons, OIDC / AD, alertes, journal d'audit.
Chaque changement de config.json est porté dans la configuration signée de l'appliance (listes.py, `enregistreur`)."""
from __future__ import annotations

import json
import os
import re
import threading

from ..model import Config, Secrets

DIR = os.environ.get('KASSETTE_STATE', '/var/lib/kassette/data')
LOCK = threading.RLock()
enregistreur = None       # listes.Enregistreur du service : version signée à chaque changement
_journal = None           # ksocle.admin.audit.Audit du service


def _path(name: str) -> str:
    return os.path.join(DIR, name)


def _atomic(path: str, data: str, mode: int):
    """Écriture atomique sans suivre de lien : fichier temporaire créé exclusivement (mkstemp, O_EXCL) dans le même
    dossier, puis rename. Le moteur root écrit aussi dans ce dossier, qui appartient à l'utilisateur kassette : un
    lien posé à la place du fichier temporaire ne doit jamais rediriger l'écriture ailleurs."""
    import tempfile
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or '.', prefix='.' + os.path.basename(path) + '.')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _lire(name: str) -> str:
    """Fichier d'état lu sans suivre de lien : le moteur des bandes (root) lit aussi ce dossier du service."""
    fd = os.open(_path(name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, encoding='utf-8') as f:
        return f.read()


class FichierAbime(ValueError):
    """config.json ou secrets.json illisible. Le contenu n'est jamais dans le message : il peut porter un secret."""

    def __init__(self, nom: str):
        self.nom = nom
        super().__init__(f'{nom} : fichier abîmé sur le disque de données / file damaged on the data disk')


def _charger(modele, nom: str):
    try:
        return modele.model_validate_json(_lire(nom))
    except ValueError:                   # JSON, UTF-8 ou valeur refusée par le modèle
        pass
    raise FichierAbime(nom)


def fichiers_abimes() -> list[str]:
    abimes = []
    for f in (load_config, load_secrets):
        try:
            f()
        except FichierAbime as e:
            abimes.append(e.nom)
    return abimes


def load_config() -> Config:
    with LOCK:
        try:
            return _charger(Config, 'config.json')
        except FileNotFoundError:
            return Config()


def save_config(cfg: Config, motif: str = 'bibliothèques changées', auteur: str = ''):
    with LOCK:
        d = cfg.model_dump(mode='json', exclude_none=True)
        d.pop('secrets', None)
        _atomic(_path('config.json'), json.dumps(d, indent=1, ensure_ascii=False), 0o640)
    if enregistreur is not None:
        enregistreur.change(motif, auteur or 'kassette')


def load_secrets() -> Secrets:
    with LOCK:
        try:
            return _charger(Secrets, 'secrets.json')
        except FileNotFoundError:
            return Secrets()


def save_secrets(sec: Secrets):
    with LOCK:
        _atomic(_path('secrets.json'), sec.model_dump_json(exclude_none=True), 0o600)


def read_json(name: str, default=None):
    try:
        return json.loads(_lire(name))
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def write_json(name: str, data, mode: int = 0o600):
    with LOCK:
        _atomic(_path(name), json.dumps(data, indent=1, ensure_ascii=False), mode)


def remove(name: str):
    try:
        os.unlink(_path(name))
    except FileNotFoundError:
        pass


# ------------------------------------------------------------------ journal d'audit
def brancher(journal):
    """Journal d'audit du service (None : fermé)."""
    global _journal
    _journal = journal


def audit(actor: str, action: str, detail: dict | None = None, ip: str | None = None, method: str | None = None):
    """Entrée du journal d'audit : acteur, méthode (local, oidc, ad, token, système), action, détail, résultat (échec pour les actions
    *.failed), adresse."""
    methode = method or getattr(actor, 'method', None) or (detail or {}).get('method') or 'systeme'
    acteur = str(actor)
    if methode == 'token':
        methode, acteur = 'jeton', re.sub(r'^token:', 'jeton:', acteur)
    e = {'acteur': acteur, 'methode': {'system': 'systeme', 'système': 'systeme'}.get(methode, methode), 'action': action,
         'detail': detail or None, 'adresse': ip or '', 'resultat': 'echec' if action.endswith('.failed') else 'ok'}
    if _journal is not None:
        _journal.ecrire(**e)
    else:
        print('audit : ' + json.dumps(e, ensure_ascii=False), flush=True)
