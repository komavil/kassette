# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ce qui emporte les secrets ou ouvre un accès : ni un jeton d'API, ni une session volée (cookie sans mot de passe ni code)."""
import pytest
from conftest import MDP, code, comptes, journal, moteur, ouvrir
from fastapi.testclient import TestClient

from kassette import configfile
from kassette.api import store
from kassette.model import Secrets

PHRASE = 'phrase-du-voleur-1234'


@pytest.fixture
def c(monkeypatch, tmp_path):
    appels = []

    def agent(op, timeout=300, **k):
        appels.append((op, k))
        return moteur(op)
    c = comptes(ouvrir(monkeypatch, tmp_path, agent))
    c.appels, c.state = appels, tmp_path
    r = c.post('/api/v1/access/tokens', json={'name': 'script', 'role': 'admin', 'days': 1, 'reauth_password': MDP})
    assert r.status_code == 200, r.text
    c.jeton = TestClient(c.app, base_url='https://testserver', headers={'Authorization': 'Bearer ' + r.json()['valeur']})
    return c


def refuse(c, methode, chemin, corps, fausse=True):
    """Refusé au jeton (403, même avec le bon mot de passe) et à la session sans preuve ou avec une fausse (401)."""
    for x in (corps, {**corps, 'reauth_password': MDP}):
        r = c.jeton.request(methode, chemin, json=x)
        assert r.status_code == 403, (chemin, r.status_code, r.text)
    for x in (corps, {**corps, 'reauth_password': 'mauvais-mot-de-passe'})[:2 if fausse else 1]:      # essais comptés par adresse
        r = c.request(methode, chemin, json=x)
        assert r.status_code == 401 and r.json()['key'] == 'auth.reauth', (chemin, r.status_code, r.text)


def test_export_avec_secrets(c):
    chemin = '/api/v1/config/file/export'
    store.save_secrets(Secrets(chap={'10/iqn.2024-01.lab.exemple:a': 'secret-exemple-1'}))
    refuse(c, 'POST', chemin, {'passphrase': PHRASE})
    assert not journal(c, 'config.file.export')
    r = c.post(chemin, json={'passphrase': PHRASE, 'reauth_password': MDP})
    assert r.status_code == 200 and configfile.parse(r.text, PHRASE)[1].chap
    for x in (c, c.jeton):                                   # sans secret : ouvert comme avant
        r = x.post(chemin, json={})
        assert r.status_code == 200 and 'secrets' not in r.text and 'secret-exemple-1' not in r.text


def test_export_avec_secrets_code_totp(c):
    """Compte à double authentification : le code convient."""
    d = c.post('/api/v1/me/totp/start', json={'password': MDP}).json()
    r = c.post('/api/v1/me/totp/enable', json={'code': code(d['totp_secret']), 'password': MDP})
    assert r.status_code == 200, r.text
    r = c.post('/api/v1/config/file/export', json={'passphrase': PHRASE, 'reauth_password': code(d['totp_secret'], 30)})
    assert r.status_code == 200, r.text


def test_sauvegarde_avec_une_phrase_donnee(c):
    """Le .kbak contient tout : la phrase de l'appelant l'ouvrirait. Avec la phrase déjà réglée, personne ne l'apprend."""
    refuse(c, 'POST', '/api/v1/appbackup/run', {'passphrase': PHRASE, 'wait': True})
    refuse(c, 'POST', '/api/v1/appbackup/run', {'passphrase': PHRASE})
    assert not c.get('/api/v1/appbackup').json()['local']
    r = c.post('/api/v1/appbackup/run', json={'passphrase': PHRASE, 'wait': True, 'reauth_password': MDP})
    assert r.status_code == 200, r.text


DEST = {'type': 'smb', 'hote': 'nas.exemple.test', 'partage': 'kbak', 'chemin': 'kassette', 'utilisateur': 'sauve'}
REGLAGES = {'actif': True, 'frequence': 'quotidienne', 'heure': '02:00', 'retention': 14, 'destination': DEST}


def test_phrase_et_destination_de_la_sauvegarde(c):
    from kassette.api import appbackup_svc as svc
    chemin = '/api/v1/appbackup/settings'
    refuse(c, 'PUT', chemin, {**REGLAGES, 'password': 'mdp-du-nas', 'passphrase': PHRASE})
    # le mot de passe de la destination n'est pas une preuve, même s'il est celui du compte
    assert c.put(chemin, json={**REGLAGES, 'password': MDP, 'passphrase': PHRASE}).status_code == 401
    assert not svc.secrets() and not svc.settings()['destination'].get('hote')
    r = c.put(chemin, json={**REGLAGES, 'password': 'mdp-du-nas', 'passphrase': 'phrase-reglee-0001', 'reauth_password': MDP})
    assert r.status_code == 200, r.text
    avant = (svc.settings(), svc.secrets())
    for change in ({'hote': 'pirate.exemple.test'}, {'partage': 'autre'}, {'chemin': 'ailleurs'}, {'utilisateur': 'x'}, {'type': 'sftp'}, {'domaine': 'EXEMPLE'}):
        refuse(c, 'PUT', chemin, {**REGLAGES, 'destination': {**DEST, **change}}, False)
        refuse(c, 'PUT', chemin, {**REGLAGES, 'destination': {**DEST, **change}, 'password': 'saisi'}, False)
    sans = {k: v for k, v in REGLAGES.items() if k != 'destination'}
    for corps in ({**REGLAGES, 'passphrase': PHRASE}, {**REGLAGES, 'actif': False, 'passphrase': ''}, {**REGLAGES, 'password': 'autre'}):
        refuse(c, 'PUT', chemin, corps, False)
    assert c.put(chemin, json=sans).status_code == 422       # destination absente : refusée, jamais effacée
    assert (svc.settings(), svc.secrets()) == avant
    # le reste ne change ni la phrase ni la destination : ouvert comme avant, avec la destination rendue par l'API
    for i, x in enumerate((c, c.jeton)):
        lu = x.get(chemin).json()
        r = x.put(chemin, json={**lu, 'retention': 20 + i})
        assert r.status_code == 200 and r.json()['retention'] == 20 + i, r.text
    for x in (c, c.jeton):                                   # phrase déjà réglée : lancement et téléchargement ouverts
        r = x.post('/api/v1/appbackup/run', json={'wait': True})
        assert r.status_code == 200, r.text
        assert x.get('/api/v1/appbackup/files/' + r.json()['file']).status_code == 200
    assert (svc.settings()['destination'], svc.secrets()) == (avant[0]['destination'], avant[1])


def test_jeton_operateur_seulement_avec_preuve(c):
    """Jeton durable qui agit : ni depuis un autre jeton, ni depuis une session volée."""
    for chemin in ('/api/v1/access/tokens',):
        refuse(c, 'POST', chemin, {'name': 'op', 'role': 'operator', 'days': 700})
        assert c.jeton.post(chemin, json={'name': 'lecture', 'role': 'reader', 'days': 1}).status_code == 403     # un jeton n'en crée aucun
        assert c.post(chemin, json={'name': 'op', 'role': 'operator', 'days': 1, 'reauth_password': MDP}).status_code == 200


def test_sauvegarde_coupee_reduite_ou_sans_destination(c):
    chemin = '/api/v1/appbackup/settings'
    d = {'type': 'nfs', 'hote': '192.0.2.8', 'export': '/svg', 'dossier': 'kassette'}
    place = {'actif': True, 'retention': 10, 'destination': d}
    r = c.put(chemin, json={**place, 'passphrase': PHRASE, 'reauth_password': MDP})
    assert r.status_code == 200, r.text
    for x in ({'actif': False, 'retention': 10}, {'actif': False, 'retention': 1}, {**place, 'actif': False}, {**place, 'retention': 9}):
        refuse(c, 'PUT', chemin, x, fausse=False)
    s = c.get(chemin).json()
    assert s['actif'] and s['retention'] == 10 and s['destination']['hote'] == '192.0.2.8'
    assert c.jeton.put(chemin, json={**place, 'retention': 12, 'heure': '03:00'}).status_code == 200        # heure, plus de copies : libre
    assert c.put(chemin, json={**place, 'actif': False, 'reauth_password': MDP}).status_code == 200


INI = {'iqn': 'iqn.2024-01.lab.exemple:a', 'chap': True}


def test_export_iscsi_ouvert_seulement_avec_preuve(c, monkeypatch):
    from kassette.api import main
    monkeypatch.setattr(main, 'sync_positions', lambda cfg: cfg)
    refuse(c, 'PUT', '/api/v1/settings', {'iscsi': {'allowed_networks': ['0.0.0.0/0']}}, fausse=False)
    refuse(c, 'PUT', '/api/v1/settings', {'iscsi': {'portals': ['192.0.2.9:3260']}}, fausse=False)
    assert c.jeton.put('/api/v1/settings', json={'iscsi': {'base_name': 'iqn.2024-01.lab.exemple:k'}}).status_code == 200
    r = c.put('/api/v1/settings', json={'iscsi': {'allowed_networks': ['192.0.2.0/24']}, 'reauth_password': MDP})
    assert r.status_code == 200 and store.load_config().iscsi.allowed_networks == ['192.0.2.0/24']
    # bibliothèque créée par un automate, export compris : comme avant ; ouvrir une bibliothèque existante : preuve
    r = c.jeton.post('/api/v1/libraries', json={'name': 'exemple', 'cartridges': 2, 'initiators': [INI]})
    assert r.status_code == 200, r.text
    lib = '/api/v1/libraries/10'
    refuse(c, 'PATCH', lib, {'demo_mode': True}, fausse=False)
    refuse(c, 'PATCH', lib, {'initiators': [INI, {'iqn': 'iqn.2024-01.lab.exemple:pirate', 'chap': True}]}, fausse=False)
    refuse(c, 'PATCH', lib, {'initiators': [{**INI, 'chap': False}]}, fausse=False)
    x = store.load_config().library('exemple')
    assert not x.demo_mode and [bool(i.chap_user) for i in x.initiators] == [True]
    assert c.jeton.patch(lib, json={'slots': 30, 'initiators': [INI]}).status_code == 200
    assert c.jeton.patch(lib, json={'initiators': []}).status_code == 200                                    # fermer : libre
    assert c.patch(lib, json={'demo_mode': True, 'reauth_password': MDP}).status_code == 200
    assert MDP not in (c.state / 'audit-attente.jsonl').read_text() if (c.state / 'audit-attente.jsonl').exists() else True
    assert all(MDP not in str(x) for x in journal(c, 'library.modify'))
