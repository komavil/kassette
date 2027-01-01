# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès administrateur : premier accès avec ou sans double authentification, QR code, profil, langue des refus."""
import re
from pathlib import Path

import pytest
from conftest import code, comptes, connecter, ouvrir

MDP = 'motdepasse-long-1'


@pytest.fixture()
def api(tmp_path, monkeypatch):
    return ouvrir(monkeypatch, tmp_path)


def console(c):
    return (Path(c.socle.appli.donnees) / 'secrets' / 'enroll-code').read_text().strip()


def commencer(c):
    r = c.post('/api/v1/setup/start', json={'code': console(c).lower()})
    assert r.status_code == 200, r.text
    return r.json()['session']


def test_code_enrolement_format(api):
    assert re.fullmatch(r'[0-9A-F]{4}(-[0-9A-F]{4}){3}', console(api))
    assert (Path(api.socle.appli.donnees) / 'secrets' / 'enroll-code').stat().st_mode & 0o777 == 0o600


def test_enrolement_sans_totp(api):
    s = api.get('/api/v1/setup/status').json()
    assert s['needs_enrollment'] and s['admin_user'] == 'kassette-admin'
    r = api.post('/api/v1/setup/start', json={'code': 'FFFF-FFFF-FFFF-FFFF'})
    assert r.status_code == 401 and r.json()['key'] == 'enrol.code_faux'
    sess = commencer(api)
    corps = {'session': sess, 'username': 'adm-bandes', 'password': MDP, 'confirmation': MDP, 'totp': False}
    r = api.post('/api/v1/setup/account', json={**corps, 'username': 'a.b'})
    assert r.status_code == 422 and r.json()['key'] == 'compte.identifiant'
    assert api.post('/api/v1/setup/account', json={**corps, 'confirmation': 'autre-mot-de-passe'}).json()['key'] == 'compte.mdp_differents'
    assert api.post('/api/v1/setup/account', json={**corps, 'password': 'court', 'confirmation': 'court'}).json()['key'] == 'compte.mdp_court'
    r = api.post('/api/v1/setup/account', json=corps)
    assert r.status_code == 200, r.text
    assert not (Path(api.socle.appli.donnees) / 'secrets' / 'enroll-code').exists()
    assert connecter(api, 'adm-bandes', MDP)['role'] == 'admin'
    me = api.get('/api/v1/me').json()
    assert me['utilisateur'] == 'adm-bandes' and me['totp'] in (False, 'off')
    # le code de la console ne sert qu'une fois
    assert api.post('/api/v1/setup/start', json={'code': 'FFFF-FFFF-FFFF-FFFF'}).json()['key'] == 'enrol.deja_fait'


def test_enrolement_avec_totp_et_qr(api):
    sess = commencer(api)
    d = api.post('/api/v1/setup/account', json={'session': sess, 'username': 'kassette-admin', 'password': MDP, 'totp': True}).json()
    assert '<svg' in d['qr_svg'] and d['otpauth'].startswith('otpauth://totp/') and 'issuer=' in d['otpauth']
    faux = '000000' if code(d['totp_secret']) != '000000' else '111111'
    r = api.post('/api/v1/setup/totp', json={'session': sess, 'code': faux})
    assert r.status_code in (400, 401) and r.json()['key'] == 'auth.totp_faux'
    assert api.post('/api/v1/setup/totp', json={'session': sess, 'code': code(d['totp_secret'])}).status_code == 200
    r = api.post('/api/v1/auth/login', json={'username': 'kassette-admin', 'password': MDP}).json()
    assert r['etape'] == 'totp' and 'role' not in r
    r = api.post('/api/v1/auth/login', json={'username': 'kassette-admin', 'password': MDP, 'totp': code(d['totp_secret'], 30)})
    assert r.status_code == 200 and r.json()['role'] == 'admin', r.text
    api.cookies.clear()                 # un code ne sert qu'une fois
    r = api.post('/api/v1/auth/login', json={'username': 'kassette-admin', 'password': MDP, 'totp': code(d['totp_secret'], 30)})
    assert r.status_code == 401


def test_profil(api):
    comptes(api, mdp=MDP)
    nouveau = 'nouveau-mot-de-passe'
    corps = {'password': nouveau, 'confirmation': nouveau}
    assert api.post('/api/v1/me/password', json={'current': 'faux-mot-de-passe', **corps}).json()['key'] == 'compte.mdp_actuel'
    assert api.post('/api/v1/me/password', json={'current': MDP, **corps}).status_code == 200
    connecter(api, 'kassette-admin', nouveau)
    # activation depuis le profil, puis désactivation avec un code valide
    d = api.post('/api/v1/me/totp/start', json={'password': nouveau}).json()
    assert '<svg' in d['qr_svg']
    r = api.post('/api/v1/me/totp/enable', json={'code': code(d['totp_secret']), 'password': nouveau})
    assert r.json()['key'] == 'totp.active'
    assert api.get('/api/v1/me').json()['totp'] in (True, 'on')
    r = api.post('/api/v1/me/totp/disable', json={'code': code(d['totp_secret'], 30), 'password': nouveau})
    assert r.json()['key'] == 'totp.desactive'
    assert api.get('/api/v1/me').json()['totp'] in (False, 'off')


def test_trop_d_echecs_et_langue(admin):
    admin.cookies.clear()
    for _ in range(5):
        r = admin.post('/api/v1/auth/login', json={'username': 'admin', 'password': 'mauvais'}, headers={'X-Langue': 'en'})
        assert r.status_code == 401 and r.json()['detail'].startswith('Invalid user name')
    r = admin.post('/api/v1/auth/login', json={'username': 'admin', 'password': 'motdepasse-de-test'}, headers={'X-Langue': 'fr'})
    assert r.status_code == 429 and r.json()['key'] == 'auth.trop_essais' and r.json()['detail'].startswith('Trop d')


def test_session_expiree(api):
    assert api.get('/api/me').status_code == api.get('/api/v1/me').status_code == 401


def test_ecriture_sans_entete_refusee(admin):
    """Requête d'un autre site avec le cookie du navigateur : refusée (l'en-tête X-Requested-With manque)."""
    admin.headers.pop('X-Requested-With')
    r = admin.put('/api/v1/settings', json={'iscsi': {}})
    assert r.status_code == 403 and r.json()['key'] == 'auth.csrf'
