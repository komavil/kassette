# SPDX-License-Identifier: AGPL-3.0-or-later
"""Administration commune (ksocle.admin) branchée sur kassette : assistant par étapes, rôles, comptes locaux, jetons d'API,
Active Directory (rôles par groupes), journal d'audit, alertes."""
import pytest
from conftest import comptes, connecter, journal, ouvrir

PW = 'motdepasse-long-1'


@pytest.fixture()
def api(tmp_path, monkeypatch):
    calls = []

    def fake_call(op, timeout=300, **kw):
        calls.append((op, kw))
        if op == 'status':
            return {'units': {}, 'libraries': [], 'fabrics': {}, 'disk': {}, 'mhvtl_version': ''}
        if op == 'system_info':
            return {'hostname': 'kassette', 'addresses': [], 'uptime': 10}
        return {'ok': True}
    c = ouvrir(monkeypatch, tmp_path, fake_call)
    c.calls, c.state = calls, tmp_path
    return c


@pytest.fixture()
def adm(api):
    return comptes(api, mdp=PW)


def test_assistant_par_etapes(api):
    s = api.get('/api/v1/setup/status').json()
    assert s['needs_enrollment'] and 'sauvegarde' in s['steps'] and 'machine' not in s['steps']        # identité : sur la console
    code = (api.state / 'secrets' / 'enroll-code').read_text().strip()
    sess = api.post('/api/v1/setup/start', json={'code': code}).json()['session']
    r = api.post('/api/v1/setup/account', json={'session': sess, 'username': 'adm-bandes', 'password': PW, 'totp': False})
    assert r.status_code == 200, r.text
    # étape « sauvegarde » : mêmes contrôles que la page, session de l'assistant après la création du compte
    dest = {'type': 'sftp', 'hote': 'nas.example', 'partage': '', 'dossier': 'k', 'utilisateur': 'sauve'}
    regl = {'actif': True, 'frequence': 'quotidienne', 'heure': '02:30', 'retention': 7, 'destination': dest,
            'password': 'Secret-NAS-0001', 'passphrase': 'Phrase-de-passe-0001'}
    for faux in ({}, {'session': 'x.y'}):
        assert api.put('/api/v1/setup/appbackup', json={**regl, **faux}).status_code in (400, 401, 403)
        assert api.post('/api/v1/setup/appbackup/test', json={'destination': dest, **faux}).status_code in (400, 401, 403, 422)
    r = api.put('/api/v1/setup/appbackup', json={**regl, 'session': sess})
    assert r.status_code == 200 and r.json()['password_set'] and 'Secret-NAS' not in r.text, r.text
    r = api.put('/api/v1/setup/access', json={'session': sess, 'oidc': {'actif': False, 'emetteur': 'https://idp.example/realms/r'}})
    assert r.status_code == 200, r.text
    assert api.post('/api/v1/setup/finish', json={'session': sess}).status_code == 200
    assert api.get('/api/v1/me').json()['role'] == 'admin'
    assert not api.get('/api/v1/setup/status').json()['needs_enrollment']
    assert api.put('/api/v1/setup/appbackup', json={**regl, 'session': sess}).status_code in (400, 401, 403, 409)


def test_roles_comptes_locaux(adm):
    api, RE = adm, {'reauth_password': PW}            # création d'un compte : confirmation de l'administrateur
    lecteur = {'username': 'lecteur', 'role': 'reader', 'password': PW}
    assert api.post('/api/v1/access/local', json=lecteur).status_code == 401
    assert api.post('/api/v1/access/local', json={**lecteur, **RE}).status_code == 200
    assert api.post('/api/v1/access/local', json={**lecteur, **RE}).json()['key'] == 'compte.existe'
    assert api.post('/api/v1/access/local', json={'username': 'op1', 'role': 'operator', 'password': 'court', **RE}).json()['key'] == 'compte.mdp_court'
    assert api.post('/api/v1/access/local', json={'username': 'op1', 'role': 'operator', 'password': PW, **RE}).status_code == 200
    # lecteur : lecture oui, administration non
    api.cookies.clear()
    assert connecter(api, 'lecteur', PW)['role'] == 'reader'
    assert api.get('/api/v1/audit').status_code == 200 and api.get('/api/v1/status').status_code == 200
    assert api.get('/api/v1/access').status_code == 403
    r = api.post('/api/v1/libraries', json={})
    assert r.status_code == 403 and r.json()['key'] in ('acces.role', 'auth.droit')
    # opérateur : bibliothèques oui (validation), système non
    api.cookies.clear()
    connecter(api, 'op1', PW)
    assert api.post('/api/v1/libraries', json={}).status_code == 422
    assert api.put('/api/v1/settings', json={'iscsi': {}}).status_code == 403
    assert api.post('/api/v1/me/password', json={'current': PW, 'password': PW + 'x', 'confirmation': PW + 'x'}).status_code == 200
    api.cookies.clear()
    connecter(api, 'kassette-admin', PW)
    assert api.request('DELETE', '/api/v1/access/local/lecteur', json={'confirmation': 'faux'}).status_code == 401
    assert api.request('DELETE', '/api/v1/access/local/lecteur', json={'confirmation': PW}).status_code == 200
    noms = [u['utilisateur'] for u in api.get('/api/v1/access/local').json()]
    assert sorted(noms) == ['kassette-admin', 'op1']
    api.request('DELETE', '/api/v1/access/local/op1', json={'confirmation': PW})
    r = api.request('DELETE', '/api/v1/access/local/kassette-admin', json={'confirmation': PW})
    assert r.status_code == 409 and r.json()['key'] in ('acces.dernier_moyen', 'compte.dernier_admin')


def test_jetons_api(adm):
    api = adm
    t = api.post('/api/v1/access/tokens', json={'name': 'supervision', 'role': 'reader', 'days': 30}).json()
    assert t['valeur'].startswith('kassette_') and 'empreinte' not in t
    assert t['valeur'] not in api.get('/api/v1/access/tokens').text
    api.cookies.clear()
    h = {'Authorization': 'Bearer ' + t['valeur']}
    assert api.get('/api/v1/audit', headers=h).status_code == 200
    assert api.put('/api/v1/settings', json={'iscsi': {}}, headers=h).status_code == 403
    assert api.get('/api/v1/audit', headers={'Authorization': 'Bearer kst_faux'}).status_code == 401
    connecter(api, 'kassette-admin', PW)
    assert api.delete('/api/v1/access/tokens/' + t['id']).status_code == 200
    api.cookies.clear()
    assert api.get('/api/v1/audit', headers=h).status_code == 401


def test_roles_par_groupes():
    from ksocle.admin.acces import role_des_groupes
    cfg = {'groupes_admin': ['dl-kassette-fc'], 'groupes_operateur': ['dl-kassette-rw'], 'groupes_lecture': ['dl-kassette-ro']}
    assert role_des_groupes(['/dl-kassette-ro', 'autre'], cfg) == 'reader'
    assert role_des_groupes(['autre', 'dl-kassette-rw'], cfg) == 'operator'
    assert role_des_groupes(['DL-KASSETTE-FC', 'dl-kassette-ro'], cfg) == 'admin'
    assert not role_des_groupes(['sans-rapport'], cfg)


AD = {'actif': True, 'serveurs': ['ldaps://dc01.example.lan:636'], 'base_dn': 'DC=example,DC=lan',
      'compte_liaison': 'CN=svc,DC=example,DC=lan', 'mot_de_passe': 'liaison', 'groupes_operateur': ['dl-kassette-rw']}


def test_ad_connexion_et_reauth(adm, monkeypatch):
    from ksocle.admin.messages import Refus

    api = adm
    assert api.put('/api/v1/access/ad', json={**AD, 'serveurs': ['http://dc01.example.lan'], 'reauth_password': PW}).status_code == 422
    r = api.put('/api/v1/access/ad', json={**AD, 'reauth_password': PW})
    assert r.status_code == 200, r.text
    assert api.socle.acces.lire_secret('ad-liaison') == 'liaison' and '"liaison"' not in r.text
    seen = {}

    def fake_auth(cfg, user, pw):
        seen['liaison'] = api.socle.acces.lire_secret('ad-liaison')
        if pw != 'mdp-ad':
            raise Refus(401, 'auth.refus')
        return user, ['dl-kassette-rw']
    monkeypatch.setattr(api.socle.acces, 'ad_authentifier', fake_auth)
    api.cookies.clear()
    assert api.post('/api/v1/auth/login', json={'username': 'jean', 'password': 'faux'}).json()['key'] == 'auth.refus'
    r = connecter(api, 'jean', 'mdp-ad')
    assert (r['role'], r['methode']) == ('operator', 'ad') and seen['liaison'] == 'liaison'
    assert api.get('/api/v1/me').json()['methode'] == 'ad'
    assert api.post('/api/v1/me/password', json={'current': 'a', 'password': PW, 'confirmation': PW}).status_code in (400, 403, 409)
    e = journal(api)
    assert any(x['action'] == 'auth.login' and x['methode'] == 'ad' for x in e)
    assert any(x['action'] == 'auth.refus' and x['resultat'] != 'ok' for x in e)


def test_reauthentification_refusee_a_un_jeton(adm):
    """Un jeton administrateur ne peut pas donner de preuve d'identité."""
    r = adm.post('/api/v1/access/tokens', json={'name': 'a', 'role': 'admin', 'days': 1, 'reauth_password': PW})
    h = {'Authorization': 'Bearer ' + r.json()['valeur']}
    adm.cookies.clear()
    for chemin in ('/api/v1/access/ad', '/api/v1/access/oidc'):
        assert adm.put(chemin, headers=h, json={'enabled': False, 'reauth': {'password': PW}}).status_code == 403


def test_chemins(adm):
    assert adm.get('/api/me').status_code == 404 and adm.get('/api/v1/me').json()['utilisateur'] == 'kassette-admin'
    assert adm.get('/api/v1/config/schema').json()['title'] == 'kassette-config'
    m = adm.get('/api/v1/auth/methods').json()
    assert (m['local'], bool(m['oidc']), bool(m['ad'])) == (True, False, False)


def test_alertes(adm):
    r = adm.put('/api/v1/alerts', json={'actif': True, 'destinataires': ['ops@example.com'], 'fournisseur': 'gmail',
                                        'serveur': 'smtp.gmail.com', 'port': 587, 'securite': 'starttls', 'auth': 'login',
                                        'utilisateur': 'a@example.com', 'expediteur': 'a@example.com'})
    assert r.status_code == 200, r.text
    assert adm.put('/api/v1/alerts', json={'destinataires': ['pas-une-adresse']}).status_code == 422
    a = adm.get('/api/v1/alerts').json()
    assert a['actif'] and a['serveur'] == 'smtp.gmail.com' and a['destinataires'] == ['ops@example.com']


@pytest.mark.parametrize('methode,chemin', [('PUT', '/api/v1/system/host'), ('PUT', '/api/v1/system/network'), ('GET', '/api/v1/system/ssh'),
                                            ('POST', '/api/v1/updates/apply'), ('PUT', '/api/v1/setup/machine')])
def test_ce_que_le_socle_fait_n_est_plus_ici(adm, methode, chemin):
    """Identité de la machine : console. Accès système, mises à jour : page Système immuable."""
    assert adm.request(methode, chemin, json={}).status_code in (404, 405)
