"""Sauvegarde de l'application kassette (.kbak) : aller-retour = état identique, mauvaise phrase, appli / version
incompatibles, droits et re-authentification de l'API, réglages (secrets jamais renvoyés), planification et
rétention, restauration depuis l'assistant de premier démarrage, moteur root (copie et remise des cartouches)."""
import datetime as dt
import hashlib
import json
import os
import shutil

import pytest
from conftest import SECRET, comptes, connecter, journal, ouvrir

import kassette  # noqa: F401  (ksocle figé)
import ksocle.kbak  # horloge des noms de fichier .kbak (ksocle)

from kassette import appbackup as ab
from kassette.model import Cartridge, Config, Initiator, Library, Secrets

PW = 'motdepasse-long-1'
PHRASE = 'phrase des sauvegardes 1'


@pytest.fixture()
def env(tmp_path, monkeypatch):
    from kassette.api import appbackup_svc
    state = tmp_path / 'state'
    state.mkdir()
    home = tmp_path / 'cartridges'          # cartouches côté moteur (simulé)
    etc = tmp_path / 'mhvtl'
    etc.mkdir()
    calls = []

    def fake_call(op, timeout=300, **kw):
        calls.append((op, kw))
        if op == 'status':
            return {'units': {}, 'libraries': [{'inventory': None} for _ in kw.get('libraries') or []],
                    'fabrics': {'targets': []}, 'disk': {}, 'mhvtl_version': None}
        if op == 'appbackup_export':
            d = kw['dossier']
            os.makedirs(os.path.join(d, 'mhvtl'))
            for n in os.listdir(etc):
                shutil.copyfile(etc / n, os.path.join(d, 'mhvtl', n))
            n = 0
            if kw['cartridges'] and home.exists():
                shutil.copytree(home, os.path.join(d, 'cartridges'))
                n = sum(len(fs) for _, _, fs in os.walk(home))
            return {'mhvtl': sorted(os.listdir(etc)), 'cartridges': n, 'cartridge_bytes': 0}
        if op == 'appbackup_restore':
            cfg = Config.model_validate(kw['config'])
            (etc / 'device.conf').write_text(json.dumps([l.serial for l in cfg.libraries]))
            if kw['dossier'] and os.path.isdir(os.path.join(kw['dossier'], 'cartridges')):
                shutil.rmtree(home, ignore_errors=True)
                shutil.copytree(os.path.join(kw['dossier'], 'cartridges'), home)
            return {'apply': {'restart': True}}
        if op == 'system_info':
            return {'hostname': 'kassette', 'addresses': [], 'uptime': 10}
        return {'ok': True}
    monkeypatch.setattr(appbackup_svc, 'hostname', lambda: 'kassette-01a')
    monkeypatch.setattr('kassette.api.etat.TLS', str(state / 'tls'))
    c = ouvrir(monkeypatch, state, fake_call)
    c.relancer = lambda: ouvrir(monkeypatch, state, fake_call)
    c.calls, c.state, c.home, c.etc = calls, state, home, etc
    return c


def peupler(c, totp=False):
    """Appliance peuplée : bibliothèque (numéro de série, cartouches, porte, initiateur CHAP), comptes, jeton,
    certificat, réglages des alertes ; admin connecté."""
    from kassette.api import store
    cfg = Config()
    cfg.libraries = [Library(id=10, name='bareos', generation='LTO8', serial='KS1A2B1', slots=20,
                             cartridges=[Cartridge(barcode='BAR001L8', slot=1), Cartridge(barcode='BAR002L8', slot=None),
                                         Cartridge(barcode='CLN001CU', slot=20, type='clean')],
                             initiators=[Initiator(iqn='iqn.1993-08.org.debian:01:client', chap_user='bareos-sd')])]
    store.save_config(cfg)
    sec = Secrets(chap={'10/iqn.1993-08.org.debian:01:client': 'secret-chap-12345'})
    store.save_secrets(sec)
    comptes(c, mdp=PW, autres=[('operateur', 'operator', None), ('admin-totp', 'admin', SECRET)])
    r = c.put('/api/v1/alerts', json={'actif': False, 'destinataires': ['ops@example.com']})
    assert r.status_code == 200, r.text
    os.makedirs(c.state / 'tls')
    (c.state / 'tls' / 'cert.pem').write_text('-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n')
    (c.state / 'tls' / 'key.pem').write_text('-----BEGIN PRIVATE KEY-----\nBBB\n-----END PRIVATE KEY-----\n')
    (c.etc / 'device.conf').write_text('VERSION: 5\nLibrary: 10\n')
    (c.etc / 'library_contents.10').write_text('Slot 1: BAR001L8\n')
    os.makedirs(c.home / '10' / 'BAR001L8')
    (c.home / '10' / 'BAR001L8' / 'data.1').write_bytes(os.urandom(4096))
    if totp:
        c.cookies.clear()
        connecter(c, 'admin-totp', PW, SECRET)
    return c.post('/api/v1/access/tokens', json={'name': 'lecture', 'role': 'reader', 'days': 30}).json()['valeur']


def empreintes(c) -> dict:
    """État de l'appliance comparé élément par élément (fichiers d'état de l'API, accès de la base, certificat, cartouches)."""
    from kassette.api import appbackup_svc as svc
    res = {}
    for n in ('config.json', *svc.FICHIERS):
        p = c.state / n
        if p.exists() and n != 'appbackup-state.json':
            res[n] = hashlib.sha256(p.read_bytes()).hexdigest()
    b = c.socle.stock
    for t, cols in (('socle_comptes', 'utilisateur, hash, role, totp_secret, totp_etat'), ('socle_jetons', 'id, nom, role, empreinte, expire')):
        res[t] = [tuple(x) for x in b.lire(f'SELECT {cols} FROM {t} ORDER BY 1')]
    res['reglages'] = {k: b.reglage(k) for k in ('oidc', 'ad', 'alertes', 'syslog')}
    res['audit'] = [x['empreinte'] for x in b.lire('SELECT empreinte FROM socle_audit ORDER BY id')]
    for r, _, fs in os.walk(c.home):
        for f in fs:
            res['cart:' + os.path.relpath(os.path.join(r, f), c.home)] = hashlib.sha256(open(os.path.join(r, f), 'rb').read()).hexdigest()
    return res


def lancer(c, **kw):
    r = c.post('/api/v1/appbackup/run', json=dict({'passphrase': PHRASE, 'wait': True, 'reauth_password': PW}, **kw))
    assert r.status_code == 200, r.text
    return r.json()


def test_aller_retour_etat_identique(env):
    peupler(env)
    r = lancer(env, cartridges=True)
    assert r['ok'] and r['file'].startswith('kassette-kassette-01a-') and r['file'].endswith('.kbak')
    avant = empreintes(env)
    f = env.state / 'appbackup' / r['file']
    e = ab.lire_entete(str(f))
    assert e['app'] == 'kassette' and e['host'] == 'kassette-01a'
    # contenu : état de l'API, certificat, mhVTL, cartouches ; pas de paquets ni de fichiers .kbak
    a = env.post('/api/v1/appbackup/preview', json={'name': r['file'], 'passphrase': PHRASE}).json()
    chemins = {x['chemin'] for x in a['elements']}
    assert {'api/config.json', 'api/secrets.json', 'api/kassette.sqlite',
            'api/tls/cert.pem', 'api/tls/key.pem', 'mhvtl/device.conf', 'mhvtl/library_contents.10',
            'cartridges/10/BAR001L8/data.1'} <= chemins
    assert not any(p.startswith('api/appbackup/') or p.endswith('.kbak') for p in chemins)
    assert not any(p.endswith('session.key') for p in chemins)          # clé des sessions jamais sauvegardée
    assert a['extra']['cartridges_data'] is True and a['extra']['libraries'][0]['serial'] == 'KS1A2B1'
    # tout casser : bibliothèque supprimée, secrets changés, jetons et certificat effacés, cartouche détruite
    from kassette.api import store
    cfg = store.load_config()
    cfg.libraries = []
    store.save_config(cfg)
    store.save_secrets(Secrets())
    env.socle.stock.ecrire('DELETE FROM socle_jetons')
    env.socle.stock.ecrire("DELETE FROM socle_comptes WHERE utilisateur='operateur'")
    shutil.rmtree(env.home)
    assert empreintes(env) != avant
    res = env.post('/api/v1/appbackup/restore', json={'name': r['file'], 'passphrase': PHRASE, 'reauth_password': PW})
    assert res.status_code == 200, res.text
    j = res.json()
    assert j['restored']['host'] == 'kassette-01a' and j['before']['file'].endswith('.kbak') and j['tls_changed'] is False        # certificat : celui en service est déjà le même
    apres = empreintes(env)
    # journal d'audit : celui du moment de la sauvegarde (l'entrée appbackup.run est écrite après), chaîne reprise
    n = len(avant['audit']) - 1
    assert apres['audit'][:n] == avant['audit'][:n] and len(apres['audit']) > n
    assert {k: v for k, v in apres.items() if k != 'audit'} == {k: v for k, v in avant.items() if k != 'audit'}
    assert env.socle.audit.verifier()['ok']
    ops = [o for o, _ in env.calls]
    assert ops.count('appbackup_restore') == 1 and not [o for o in ops if o.startswith('system_') and o != 'system_info']     # identité de la machine gardée
    restore = next(kw for o, kw in env.calls if o == 'appbackup_restore')
    assert restore['chap'] == {'10/iqn.1993-08.org.debian:01:client': 'secret-chap-12345'}
    assert Config.model_validate(restore['config']).libraries[0].serial == 'KS1A2B1'
    assert journal(env)[0]['action'] == 'appbackup.restore'


def test_cle_des_sessions_hors_des_sauvegardes_et_sessions_fermees(env, tmp_path):
    """Clé des sessions absente du .kbak ; après la restauration, les sessions ouvertes avant ne valent plus."""
    peupler(env)
    cookies = dict(env.cookies)
    r = lancer(env)
    f = env.state / 'appbackup' / r['file']
    _, manifest = ab.ouvrir(str(f), PHRASE, str(tmp_path / 'ouvert'))
    assert not any(x['path'].endswith('session.key') for x in manifest['files'])
    res = env.post('/api/v1/appbackup/restore', json={'name': r['file'], 'passphrase': PHRASE, 'reauth_password': PW})
    assert res.status_code == 200, res.text
    env.cookies.clear()
    env.cookies.update(cookies)
    assert env.get('/api/v1/appbackup').status_code == 401
    env.cookies.clear()
    connecter(env, 'kassette-admin', PW)


ANCIENS = os.path.join(os.path.dirname(__file__), 'donnees', 'ancienne-administration', '0.5.1')


def test_exports_sans_secret_ni_empreinte(env):
    """Configuration exportée sans phrase, aperçu, paquet de support, état : aucune empreinte, aucun secret."""
    from kassette.api import store
    peupler(env)
    interdits = ('scrypt$', 'secret-chap-12345', SECRET)
    for fmt in ('yaml', 'json'):
        t = env.post('/api/v1/config/file/export', json={'format': fmt}).text
        assert len(t) > 100 and not [x for x in interdits if x in t], fmt
    texte = env.post('/api/v1/config/file/export', json={}).text
    for r in (env.post('/api/v1/config/file/preview', json={'content': texte}), env.get('/api/v1/status'), env.get('/api/v1/appbackup')):
        assert r.status_code == 200 and not [x for x in interdits if x in r.text], r.text
    # réimporté sans phrase : secrets CHAP en service gardés
    r = env.post('/api/v1/config/file/apply', json={'content': texte, 'reauth_password': PW, 'sections': ['iscsi', 'libraries']})
    assert r.status_code == 200, r.text
    assert store.load_secrets().chap == {'10/iqn.1993-08.org.debian:01:client': 'secret-chap-12345'}


def test_mot_de_passe_du_nas_jamais_envoye_ailleurs(env, monkeypatch):
    from kassette.api import appbackup_svc as svc
    peupler(env)
    d = {'type': 'smb', 'hote': 'nas.exemple.test', 'partage': 'kbak', 'chemin': '', 'utilisateur': 'svc'}
    r = env.put('/api/v1/appbackup/settings', json={'actif': False, 'destination': d, 'password': 'mdp-du-nas', 'reauth_password': PW})
    assert r.status_code == 200, r.text
    vus = []

    class Dest:
        def __init__(self, d, mdp, **k):
            vus.append(mdp)

        def decrire(self):
            return 'x'

        def lister(self):
            return []

        def tester(self):
            return {'ok': True, 'destination': 'x'}
    monkeypatch.setattr(svc.ab, 'Destination', Dest)
    assert env.post('/api/v1/appbackup/test', json={'destination': dict(d, partage='autre')}).status_code == 200 and vus == ['mdp-du-nas']
    vus.clear()
    for change in ({'hote': 'ailleurs.exemple.test'}, {'type': 'sftp'}, {'utilisateur': 'autre'}):
        for methode, chemin, corps in (('POST', '/api/v1/appbackup/test', {}), ('POST', '/api/v1/appbackup/destination', {}),
                                       ('PUT', '/api/v1/appbackup/settings', {'actif': False, 'reauth_password': PW})):
            r = env.request(methode, chemin, json={**corps, 'destination': {**d, **change}})
            assert r.status_code == 422 and r.json()['code'] == 'destination_mdp', (chemin, change, r.text)
    assert vus == [] and svc.secrets()['destination_password'] == 'mdp-du-nas'
    assert env.post('/api/v1/appbackup/test', json={'destination': dict(d, hote='ailleurs.exemple.test'), 'password': 'saisi'}).status_code == 200
    assert vus == ['saisi']


def test_jeton_ne_fait_pas_envoyer_les_secrets_ailleurs(env):
    """Réglages d'alertes par jeton administrateur : refusés, le mot de passe SMTP reste pour son serveur."""
    peupler(env)
    s = env.socle
    r = env.put('/api/v1/alerts', json={'actif': False, 'fournisseur': 'relais', 'serveur': 'smtp.exemple.test', 'port': 587, 'securite': 'starttls',
                                        'auth': 'login', 'utilisateur': 'u', 'expediteur': 'a@exemple.test'})
    assert r.status_code == 200, r.text
    s.alertes.poser_secret('smtp-secret')
    t = env.post('/api/v1/access/tokens', json={'name': 'a', 'role': 'admin', 'days': 1, 'reauth_password': PW}).json()['valeur']
    env.cookies.clear()
    h = {'Authorization': f'Bearer {t}'}
    a = env.get('/api/v1/alerts', headers=h).json()
    assert s.acces.lire_secret('smtp-password') == 'smtp-secret'
    for corps in ({**a, 'serveur': 'intrus.exemple.test'}, a):
        r = env.put('/api/v1/alerts', headers=h, json=corps)
        assert r.status_code == 403 and r.json()['key'] == 'auth.humain_requis', r.text
    assert s.alertes.cfg()['serveur'] == 'smtp.exemple.test' and s.acces.lire_secret('smtp-password') == 'smtp-secret'


def test_sans_donnees_des_cartouches_par_defaut(env):
    peupler(env)
    r = lancer(env)
    a = env.post('/api/v1/appbackup/preview', json={'name': r['file'], 'passphrase': PHRASE}).json()
    assert not any(x['chemin'].startswith('cartridges/') for x in a['elements'])
    assert a['extra']['cartridges_data'] is False


def test_mauvaise_phrase_et_compatibilite(env, tmp_path):
    peupler(env)
    r = lancer(env)
    x = env.post('/api/v1/appbackup/preview', json={'name': r['file'], 'passphrase': 'mauvaise phrase 123'},
                 headers={'X-Langue': 'fr'})
    assert x.status_code == 403 and x.json()['code'] == 'phrase' and 'Phrase de passe incorrecte' in x.json()['detail']
    # autre appli, version plus récente
    src = tmp_path / 's'
    src.mkdir()
    (src / 'a').write_text('x')
    d = env.state / 'appbackup'
    ab.creer(str(d / 'kbmc-h-20261226-020000-v0.3.0.kbak'), appli='kbmc', version='0.3.0', hote='h', phrase=PHRASE,
             dossier=str(src))
    ab.creer(str(d / 'kassette-h-20261226-020000-v9.0.0.kbak'), appli='kassette', version='9.0.0', hote='h',
             phrase=PHRASE, dossier=str(src))
    a = env.post('/api/v1/appbackup/restore', json={'name': 'kbmc-h-20261226-020000-v0.3.0.kbak', 'passphrase': PHRASE,
                                                    'reauth_password': PW})
    assert a.status_code == 422 and a.json()['code'] == 'appli'
    v = env.post('/api/v1/appbackup/restore', json={'name': 'kassette-h-20261226-020000-v9.0.0.kbak',
                                                    'passphrase': PHRASE, 'reauth_password': PW})
    assert v.status_code == 422 and v.json()['code'] == 'version'
    # fichier envoyé d'une autre appli refusé à l'envoi
    u = env.post('/api/v1/appbackup/upload?name=autre.kbak',
                 content=(d / 'kbmc-h-20261226-020000-v0.3.0.kbak').read_bytes())
    assert u.status_code == 422 and not (d / 'autre.kbak').exists()


def test_droits_et_reauthentification(env):
    tok = peupler(env, totp=True)
    r = lancer(env)
    # restauration : preuve d'identité exigée
    for preuve in ({}, {'reauth_password': 'faux'}):
        x = env.post('/api/v1/appbackup/restore', json={'name': r['file'], 'passphrase': PHRASE, **preuve})
        assert x.status_code == 401 and x.json()['key'] == 'auth.reauth'
    # jeton Lecture : aucun accès
    from fastapi.testclient import TestClient
    lecteur = TestClient(env.app, base_url='https://testserver', headers={'Authorization': 'Bearer ' + tok})
    assert lecteur.get('/api/v1/appbackup').status_code == 403
    assert lecteur.get('/api/v1/appbackup/files/' + r['file']).status_code == 403
    assert lecteur.post('/api/v1/appbackup/run', json={'passphrase': PHRASE}).status_code == 403
    anonyme = TestClient(env.app, base_url='https://testserver')
    assert anonyme.get('/api/v1/appbackup').status_code == 401
    # téléchargement (administrateur) : le fichier lui-même, au journal d'audit
    dl = env.get('/api/v1/appbackup/files/' + r['file'])
    assert dl.status_code == 200 and dl.content.startswith(ab.MAGIC)
    assert env.get('/api/v1/appbackup/files/..%2Fsecrets.json').status_code in (404, 422)


def test_reglages_secrets_jamais_renvoyes(env):
    peupler(env)
    base = {'actif': True, 'frequence': 'quotidienne', 'heure': '02:00', 'retention': 14,
            'destination': {'type': 'smb', 'hote': 'nas.example.com', 'partage': 'kbak', 'chemin': 'kassette',
                            'utilisateur': 'kbak'}, 'reauth_password': PW}
    assert env.put('/api/v1/appbackup/settings', json=base).json()['key'] == 'sauvegarde.phrase_absente'
    assert env.put('/api/v1/appbackup/settings', json=dict(base, passphrase='court')).status_code == 422
    assert env.put('/api/v1/appbackup/settings', json=dict(base, heure='25:00', passphrase=PHRASE)).status_code == 422
    r = env.put('/api/v1/appbackup/settings', json=dict(base, password='mdp-du-nas', passphrase=PHRASE))
    assert r.status_code == 200 and r.json()['password_set'] and r.json()['passphrase_set']
    g = env.get('/api/v1/appbackup').text
    assert 'mdp-du-nas' not in g and PHRASE not in g
    assert oct(os.stat(env.state / 'appbackup-secrets.json').st_mode & 0o777) == '0o600'
    # None : inchangé ; '' : effacé
    env.put('/api/v1/appbackup/settings', json=dict(base, actif=False, password=''))
    s = env.get('/api/v1/appbackup/settings').json()
    assert not s['password_set'] and s['passphrase_set'] and s['destination']['partage'] == 'kbak'
    from kassette.api import store
    assert journal(env)[0]['action'] == 'appbackup.settings'
    # le réglage n'entre pas dans le fichier de configuration
    cf = env.post('/api/v1/config/file/export', json={'passphrase': 'phrase-config-12', 'reauth_password': PW}).text
    assert 'appbackup' not in cf and 'nas.example.com' not in cf


class FausseDestination:
    def __init__(self, dossier):
        self.d = dossier
        os.makedirs(dossier, exist_ok=True)

    def decrire(self):
        return 'smb://nas/kbak/kassette'

    def envoyer(self, local, nom):
        shutil.copyfile(local, os.path.join(self.d, nom))

    def lister(self):
        return [{'nom': n, 'taille': os.path.getsize(os.path.join(self.d, n))} for n in sorted(os.listdir(self.d))]

    def supprimer(self, nom):
        os.unlink(os.path.join(self.d, nom))

    def recuperer(self, nom, local, maxi=None):
        shutil.copyfile(os.path.join(self.d, nom), local)

    def appliquer_retention(self, appli, hote, garder):
        partis = ab.a_supprimer([e['nom'] for e in self.lister()], appli, hote, garder)
        for n in partis:
            self.supprimer(n)
        return partis


def test_planification_retention_et_echec(env, tmp_path, monkeypatch):
    from kassette.api import appbackup_svc as svc, store
    peupler(env)
    nas = FausseDestination(str(tmp_path / 'nas'))
    monkeypatch.setattr(svc, 'destination', lambda r=None, password=None: nas)
    env.put('/api/v1/appbackup/settings', json={'actif': True, 'heure': '02:00', 'retention': 2, 'passphrase': PHRASE, 'reauth_password': PW,
                                               'destination': {'type': 'nfs', 'hote': 'nas', 'export': '/srv/kbak'}})
    tz = dt.timezone(dt.timedelta(hours=1))
    jour = dt.datetime(2030, 1, 1, 1, 0, tzinfo=tz)
    st = svc.run_state()
    st['last_attempt'] = int(jour.timestamp())
    store.write_json('appbackup-state.json', st)
    assert not svc.tick(jour.replace(hour=1, minute=59))
    noms = []
    for i in range(3):                       # trois échéances : rétention 2 sur la destination et en local
        quand = jour + dt.timedelta(days=i, hours=1, minutes=0, seconds=30)
        monkeypatch.setattr(ksocle.kbak, '_maintenant', lambda q=quand: q)
        assert svc.tick(quand)
        assert not svc.tick(quand + dt.timedelta(minutes=5))      # une seule fois par échéance
        noms.append(svc.run_state()['last_ok']['file'])
    assert [e['nom'] for e in nas.lister()] == noms[1:]
    assert sorted(os.listdir(env.state / 'appbackup')) == noms[1:]
    last = svc.run_state()['last_ok']
    assert last['trigger'] == 'scheduled' and last['destination'] == 'smb://nas/kbak/kassette'
    assert journal(env)[0]['action'] == 'appbackup.run' and journal(env)[0]['methode'] == 'systeme'
    # arrêt de plusieurs jours : une seule exécution au retour (pas de rattrapage multiple)
    retour = jour + dt.timedelta(days=10, hours=5)
    monkeypatch.setattr(ksocle.kbak, '_maintenant', lambda: retour)
    assert svc.tick(retour) and not svc.tick(retour + dt.timedelta(minutes=1))
    # échec : état, audit, problème des alertes (e-mail)
    def panne(*a):
        raise ab.ErreurSauvegarde('destination', detail='NT_STATUS_ACCESS_DENIED')
    nas.envoyer = panne
    lendemain = retour + dt.timedelta(days=1)
    monkeypatch.setattr(ksocle.kbak, '_maintenant', lambda: lendemain)
    assert svc.tick(lendemain.replace(hour=2, minute=1))
    s = env.get('/api/v1/appbackup').json()['state']
    assert s['last_error']['error'].endswith('NT_STATUS_ACCESS_DENIED') and not s['last']['ok']
    assert journal(env)[0]['action'] == 'appbackup.run.failed'
    assert any(p['cle'] == 'appbackup' for p in env.socle.problemes())
    # tableau de bord : résumé sans secret
    st = env.get('/api/v1/status').json()['appbackup']
    assert st['enabled'] and st['last_ok'] and st['last_error'] and PHRASE not in json.dumps(st)


def test_restauration_depuis_l_assistant(env, tmp_path, monkeypatch):
    from kassette.api import appbackup_svc as svc
    peupler(env)
    r = lancer(env)
    kbak = (env.state / 'appbackup' / r['file']).read_bytes()
    avant = empreintes(env)
    # appliance neuve : état vide, code de premier accès sur la console
    env.socle.fermer()
    for n in os.listdir(env.state):
        p = env.state / n
        shutil.rmtree(p) if p.is_dir() else p.unlink()
    neuf = env.relancer()
    neuf.state, neuf.home = env.state, env.home
    code = (env.state / 'secrets' / 'enroll-code').read_text().strip()
    assert neuf.get('/api/v1/setup/status').json()['needs_enrollment']
    assert neuf.post('/api/v1/setup/restore/upload?name=x.kbak&session=a.b', content=kbak).json()['key'] == 'enrol.expire'
    sess = neuf.post('/api/v1/setup/start', json={'code': code}).json()['session']
    u = neuf.post(f'/api/v1/setup/restore/upload?name={r["file"]}&session={sess}', content=kbak)
    assert u.status_code == 200, u.text
    # phrase fausse : essai compté sur les deux routes ; phrase bonne : rien de compté
    acces = neuf.socle.acces
    comptes_ = []
    vrai = acces.echec
    monkeypatch.setattr(acces, 'echec', lambda *x, **k: (comptes_.append(k.get('essai') is not None), vrai(*x, **k))[1])
    for route in ('preview', 'apply'):
        x = neuf.post('/api/v1/setup/restore/' + route, json={'session': sess, 'name': r['file'], 'passphrase': 'mauvaise phrase 123'})
        assert x.status_code == 403 and x.json()['code'] == 'phrase'
    assert comptes_ == [True, True]
    p = neuf.post('/api/v1/setup/restore/preview', json={'session': sess, 'name': r['file'], 'passphrase': PHRASE})
    assert p.status_code == 200 and p.json()['entete']['host'] == 'kassette-01a'
    a = neuf.post('/api/v1/setup/restore/apply', json={'session': sess, 'name': r['file'], 'passphrase': PHRASE})
    assert a.status_code == 200, a.text
    assert not neuf.get('/api/v1/setup/status').json()['needs_enrollment']
    apres = empreintes(neuf)
    assert {k: v for k, v in apres.items() if k != 'audit'} == {k: v for k, v in avant.items() if k != 'audit'}
    # l'assistant est fermé : plus de restauration sans compte
    r2 = neuf.post('/api/v1/setup/restore/apply', json={'session': sess, 'name': r['file'], 'passphrase': PHRASE})
    assert r2.status_code in (400, 401, 403, 409), r2.text
    assert neuf.post('/api/v1/setup/start', json={'code': code}).json()['key'] == 'enrol.deja_fait'
    connecter(neuf, 'kassette-admin', PW)            # compte de la sauvegarde
    # depuis la destination (autre partage) : liste puis récupération
    nas = FausseDestination(str(tmp_path / 'nas2'))
    nas.envoyer(str(env.state / 'appbackup' / r['file']), r['file'])
    monkeypatch.setattr(svc, 'destination', lambda r=None, password=None: nas)
    lst = neuf.post('/api/v1/appbackup/destination', json={'destination': {'type': 'sftp', 'hote': 'nas',
                                                                             'utilisateur': 'kbak'}, 'password': 'x'})
    assert r['file'] in [f['nom'] for f in lst.json()['files']]


# ------------------------------------------------------------------ moteur root (opérations réelles, sans systemd)

def test_moteur_copie_et_remise_des_cartouches(tmp_path, monkeypatch):
    from kassette.agent import appbackup as ag, ops
    base = tmp_path / 'appbackup'
    work = base / 'kbak-x' / 'source'
    work.mkdir(parents=True)
    etc, home = tmp_path / 'etc', tmp_path / 'home'
    etc.mkdir()
    (etc / 'device.conf').write_text('VERSION: 5\n')
    (etc / 'library_contents.10.persist').write_text('Slot 1: BAR001L8\n')
    (etc / 'autre.conf').write_text('non')
    (home / '10' / 'BAR001L8').mkdir(parents=True)
    (home / '10' / 'BAR001L8' / 'data.1').write_bytes(b'donnees')
    (home / '10' / 'pas-un-code').mkdir()
    monkeypatch.setattr(ag, 'BASE', str(base))
    monkeypatch.setattr(ops, 'ETC', str(etc))
    monkeypatch.setattr(ops, 'HOME', str(home))
    with pytest.raises(ops.OpError):
        ag.appbackup_export(str(tmp_path))                  # hors du dossier de travail
    os.symlink(str(tmp_path), str(base / 'lien'))
    with pytest.raises(ops.OpError):
        ag.appbackup_export(str(base / 'lien'))             # lien symbolique refusé
    rep = ag.appbackup_export(str(work), cartridges=True, libraries=[10])
    assert rep['mhvtl'] == ['device.conf', 'library_contents.10.persist'] and rep['cartridges'] == 1
    assert (work / 'cartridges' / '10' / 'BAR001L8' / 'data.1').read_bytes() == b'donnees'
    assert not (work / 'mhvtl' / 'autre.conf').exists() and not (work / 'cartridges' / '10' / 'pas-un-code').exists()
    # remise : services arrêtés, cartouche remplacée, application de la configuration forcée
    shutil.rmtree(home / '10' / 'BAR001L8')
    appels = []
    monkeypatch.setattr(ag, 'run', lambda a, **k: appels.append(a) or '')
    monkeypatch.setattr(ops, 'apply', lambda config, chap, force, start: appels.append(('apply', force)) or {'restart': True})
    monkeypatch.setattr(ops, 'ensure_running', lambda: {'units': []})
    cfg = Config(libraries=[Library(id=10, name='b', generation='LTO8', serial='KS0001',
                                    cartridges=[Cartridge(barcode='BAR001L8', slot=1)])])
    out = ag.appbackup_restore(str(work), cfg.model_dump(mode='json'), {})
    assert (home / '10' / 'BAR001L8' / 'data.1').read_bytes() == b'donnees' and out['cartridges'] == 1
    assert ['systemctl', 'stop', 'mhvtl.target'] in appels and ('apply', True) in appels
    assert not (etc / 'library_contents.10.persist').exists()


def test_service_autorise_netlink_pour_smbclient():
    """smbclient liste les interfaces par netlink : sans AF_NETLINK dans l'unité, aucune sauvegarde vers SMB."""
    import pathlib
    decl = (pathlib.Path(__file__).resolve().parents[2] / 'appliance' / 'kassette_socle' / '__init__.py').read_text()
    assert 'AF_NETLINK' in decl


def test_fichiers_de_plus_de_1_mio(env, tmp_path):
    """ksocle refuse un corps de plus de 1 Mio, sauf sur les routes déclarées : sauvegarde envoyée, fichier de configuration."""
    peupler(env)
    src = tmp_path / 'gros'
    src.mkdir()
    (src / 'a').write_bytes(os.urandom(3 << 20))
    f = tmp_path / 'kassette-h-20261226-020000-v0.0.1.kbak'
    ab.creer(str(f), appli='kassette', version=kassette.__version__, hote='h', phrase=PHRASE, dossier=str(src))
    u = env.post('/api/v1/appbackup/upload?name=' + f.name, content=f.read_bytes())
    assert u.status_code == 200 and u.json()['size'] > 3 << 20, u.text
    txt = env.post('/api/v1/config/file/export', json={}).text + '# commentaire\n' * 100_000
    for route, plus in (('preview', {}), ('apply', {'sections': ['libraries'], 'reauth_password': PW})):
        x = env.post('/api/v1/config/file/' + route, json={'content': txt, **plus})
        assert x.status_code == 200, x.text
    assert env.post('/api/v1/settings', json={'x': 'a' * (2 << 20)}).status_code == 413
