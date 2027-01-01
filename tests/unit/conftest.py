# SPDX-License-Identifier: AGPL-3.0-or-later
import os
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))
os.environ.setdefault('KASSETTE_SCHEDULER', '0')

import pytest  # noqa: E402

import kassette  # noqa: E402,F401 - rend ksocle (kassette/_vendor) importable

MDP, SECRET = 'motdepasse-de-test', 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
ENTETES = {'X-Requested-With': 'kassette'}


@pytest.fixture(autouse=True)
def _administration_fermee(tmp_path_factory, monkeypatch):
    """Un service ouvert par un test ne sert jamais au suivant ; clé des sessions dans un dossier du test."""
    monkeypatch.setenv('KASSETTE_CLE_SESSION', str(tmp_path_factory.mktemp('run') / 'session.key'))
    yield
    fermer()


def code(secret: str = SECRET, decalage: int = 0) -> str:
    from ksocle.admin.acces import totp_a
    return totp_a(secret, int(time.time()) + decalage)


def moteur(op, timeout=300, **k):
    """Moteur des bandes de remplacement."""
    return {'status': {'units': {}, 'libraries': [], 'fabrics': {}, 'disk': {}, 'mhvtl_version': ''}, 'system_info': {},
            'journal': []}.get(op, {'ok': True})


_ouverts = []


def fermer():
    from kassette import travaux
    while _ouverts:
        _ouverts.pop().fermer()
    travaux._ici.clear()


def ouvrir(monkeypatch, dossier, agent=moteur):
    """Service complet sur `dossier` (client du navigateur, sans session)."""
    from fastapi.testclient import TestClient
    from kassette.api import agent as a, main, store
    fermer()
    monkeypatch.setattr(store, 'DIR', str(dossier))
    if agent is not None:
        monkeypatch.setattr(a, 'call', agent)
    c = TestClient(main.creer(), base_url='https://testserver', headers=ENTETES)
    c.socle = c.app.state.socle
    _ouverts.append(c.socle)
    return c


def connecter(c, u, mdp=MDP, secret=None):
    r = c.post('/api/v1/auth/login', json={'username': u, 'password': mdp, **({'totp': code(secret)} if secret else {})})
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture
def admin(monkeypatch, tmp_path):
    """Service neuf, compte « admin » (sans double authentification) connecté."""
    c = ouvrir(monkeypatch, tmp_path)
    c.socle.acces.creer_local('admin', MDP, 'admin', False, MDP)
    connecter(c, 'admin')
    return c


def comptes(c, admin='kassette-admin', mdp=MDP, autres=()):
    """Comptes locaux créés directement, puis `admin` connecté. `autres` : (nom, rôle, clé TOTP ou None)."""
    from ksocle.admin.acces import hacher
    a = c.socle.acces
    a.creer_local(admin, mdp, 'admin', False, mdp)
    for nom, role, cle in autres:
        c.socle.stock.ecrire('INSERT INTO socle_comptes (utilisateur, hash, role, totp_secret, totp_etat, cree) VALUES (?,?,?,?,?,2)',
                             (nom, hacher(mdp), role, cle, 'on' if cle else 'off'))
    connecter(c, admin, mdp)
    return c


def journal(c, action=None, limite=50):
    """Entrées du journal d'audit, la plus récente d'abord."""
    return [e for e in c.socle.audit.lister(limite=limite)['entrees'] if action in (None, e['action'])]
