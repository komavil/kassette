# SPDX-License-Identifier: AGPL-3.0-or-later
"""Travaux du service annoncés au moteur de l'appliance, refusés pendant une mise en service ; certificat et restauration, qui relancent
le service, n'en interrompent aucun ; santé."""
import json
import threading
import time
import types

import pytest
from conftest import MDP as PW, connecter, moteur, ouvrir
from ksocle.admin.messages import Refus

from kassette import __version__, travaux
from kassette.agent import occupation
from kassette.api import agent, appbackup_svc, store

PHRASE = {'passphrase': 'phrase-exemple-longue', 'reauth_password': PW}


@pytest.fixture
def service(monkeypatch, tmp_path):
    monkeypatch.setenv('KASSETTE_PAUSE', str(tmp_path / 'pause.json'))
    c = ouvrir(monkeypatch, tmp_path)
    c.socle.acces.creer_local('admin', PW, 'admin', False, PW)
    c.socle.acces.creer_local('lecteur', PW, 'reader', False, PW)
    connecter(c, 'admin')
    travaux.demarrer(tmp_path, 'kassette')
    d = tmp_path / 'travaux'
    c.annonces = lambda: sorted(p.name.split('-')[0] for p in d.iterdir()) if d.is_dir() else []

    def pause(oui=True):
        p = tmp_path / 'pause.json'
        p.write_text(json.dumps({'fin': time.clock_gettime(time.CLOCK_BOOTTIME) + 600})) if oui else p.unlink()
    c.pause = pause
    yield c
    monkeypatch.delenv('KASSETTE_PAUSE')
    travaux.commun._dossier = None
    travaux.commun.surveiller('')


def test_ordre_annonce_pendant_qu_il_dure(service, monkeypatch):
    vus = []
    monkeypatch.setattr(agent, 'call', lambda op, timeout=300, **k: vus.append(service.annonces()) or moteur(op))
    r = service.post('/api/v1/libraries', json={'name': 'essai', 'drives': 1, 'slots': 4, 'cartridges': 1})
    assert r.status_code == 200, r.text
    assert vus and all(a == ['cartouches'] for a in vus) and service.annonces() == []
    vus.clear()
    assert service.get('/api/v1/status').status_code == 200
    assert vus and not any(vus)                              # une lecture ne retient rien


def test_ordres_refuses_pendant_la_pause(service):
    service.pause()
    for m, u, corps in (('POST', '/api/v1/libraries', {}), ('PATCH', '/api/v1/libraries/10', {}), ('PUT', '/api/v1/settings', {}),
                        ('PUT', '/api/v1/system/tls', {}), ('POST', '/api/v1/config/file/apply', {}), ('POST', '/api/v1/appbackup/run', PHRASE)):
        r = service.request(m, u, json=corps, headers={'X-Langue': 'en'})
        assert r.status_code == 503 and r.headers['Retry-After'] == '60' and 'update is being put' in r.json()['detail'], (u, r.text)
    assert service.annonces() == [] and service.get('/api/v1/status').status_code == 200
    service.pause(False)
    assert service.post('/api/v1/libraries/10/map', json={'action': 'open'}).status_code != 503


def test_refus_du_moteur_rendu_pareil(service, monkeypatch):
    def refuse(op, timeout=300, **k):
        raise agent.AgentError(occupation.REFUS)
    monkeypatch.setattr(agent, 'call', refuse)
    r = service.get('/api/v1/system')
    assert r.status_code == 503 and r.headers['Retry-After'] == '60' and r.json()['key'] == 'travaux.pause'


def test_lecteur_ou_inconnu_ne_retient_rien(service, monkeypatch):
    """Seul un compte qui a le droit d'agir annonce un travail."""
    vus, vrai = [], travaux.ouvrir
    monkeypatch.setattr(travaux, 'ouvrir', lambda nom, **k: vus.append(nom) or vrai(nom, **k))
    service.cookies.clear()
    assert service.post('/api/v1/libraries', json={}).status_code == 401
    assert service.post('/api/v1/setup/restore/upload?name=x.kbak&session=faux', content=b'x').status_code in (400, 401, 403, 409)
    connecter(service, 'lecteur')
    assert service.post('/api/v1/libraries', json={}).status_code == 403 and not vus


def test_envoi_annonce_des_le_premier_octet(service, monkeypatch):
    """Annoncé avant que le corps soit lu, retiré quand l'envoi casse."""
    from kassette.api import appbackup_routes
    vus = []

    async def recevoir(request, nom):
        vus.append(service.annonces())
        async for _ in request.stream():
            vus.append(service.annonces())
        raise OSError('disque plein')
    monkeypatch.setattr(appbackup_routes, '_recevoir', recevoir)
    with pytest.raises(OSError):
        service.post('/api/v1/appbackup/upload?name=x.kbak', content=iter([b'a', b'b']))
    assert len(vus) >= 2 and all(a == ['envoi'] for a in vus) and service.annonces() == [] and not travaux._ici


def test_sauvegarde_acceptee_va_au_bout(service, monkeypatch):
    """« Sauvegarder maintenant » : place prise et travail annoncé avant de répondre ; la pause venue ensuite n'y change rien."""
    va, fait, vus = threading.Event(), threading.Event(), []

    def lancer(*a, **k):
        assert va.wait(10)
        vus.append(service.annonces())
        fait.set()
    monkeypatch.setattr(appbackup_svc, '_lancer', lancer)
    assert service.post('/api/v1/appbackup/run', json=PHRASE).json() == {'started': True}
    assert service.annonces() == ['sauvegarde']
    assert service.post('/api/v1/appbackup/run', json=PHRASE).status_code == 409        # refusée, jamais « ok » puis abandonnée
    service.pause()
    va.set()
    assert fait.wait(10) and vus == [['sauvegarde']]
    for f in threading.enumerate():
        if f.name == 'kassette-appbackup-run':
            f.join(10)
    assert service.annonces() == [] and not appbackup_svc.RUN_LOCK.locked()


def test_sauvegarde_planifiee_reportee(service, monkeypatch):
    lances = []
    monkeypatch.setattr(appbackup_svc.ab, 'a_lancer', lambda *a: True)
    monkeypatch.setattr(appbackup_svc, '_lancer', lambda *a, **k: lances.append(service.annonces()))
    service.pause()
    assert appbackup_svc.tick() is False and not lances and not appbackup_svc.run_state().get('last_attempt')
    service.pause(False)
    assert appbackup_svc.tick() is True and lances == [['sauvegarde']] and service.annonces() == []


def test_sauvegarde_en_echec_ne_laisse_rien_en_cours(service, monkeypatch):
    """L'état final ne s'écrit pas (disque plein) : ni travail annoncé, ni « en cours » affiché."""
    vrai = appbackup_svc._etat

    def etat(**k):
        if k.get('running', 1) is None:
            raise OSError(28, 'plein')
        vrai(**k)
    monkeypatch.setattr(appbackup_svc, '_etat', etat)
    monkeypatch.setattr(appbackup_svc, 'creer', lambda *a: 1 / 0)
    with pytest.raises(OSError):
        appbackup_svc.lancer('manual', 'admin', None, 'phrase-exemple-longue')
    assert appbackup_svc.run_state()['running'] and appbackup_svc.summary()['running'] is False
    assert service.annonces() == [] and not travaux._ici and not appbackup_svc.RUN_LOCK.locked()


def restaurer(c):
    return appbackup_svc.restaurer('x.kbak', 'phrase', 'admin', None, c.socle)


def test_restauration_annoncee(service, monkeypatch):
    vus = []

    def fait(*a, **k):
        vus.append(service.annonces())
        raise appbackup_svc.ab.ErreurSauvegarde('phrase')
    monkeypatch.setattr(appbackup_svc.ab, 'restaurer', fait)
    with pytest.raises(appbackup_svc.ab.ErreurSauvegarde):
        restaurer(service)
    assert vus == [['restauration']] and service.annonces() == []


@pytest.mark.parametrize('autre', ['cartouches', 'envoi', 'systeme'])
def test_restauration_ne_coupe_aucun_travail(service, monkeypatch, autre):
    """Elle finit par relancer le service : refusée si un travail est en cours, et aucun ne commence avant sa fin."""
    monkeypatch.setattr(appbackup_svc.ab, 'restaurer', lambda *a, **k: pytest.fail('commencée'))
    with travaux.en_cours(autre):
        with pytest.raises(Refus) as e:
            restaurer(service)
        assert e.value.code == 409 and service.annonces() == [autre] and not appbackup_svc.RUN_LOCK.locked()
    with travaux.en_cours('restauration', seul=True):
        r = service.post('/api/v1/libraries', json={}, headers={'X-Langue': 'en'})
        assert r.status_code == 409 and 'restore in progress' in r.json()['detail'], r.text
        assert service.annonces() == ['restauration']
    assert service.post('/api/v1/libraries', json={}).status_code == 422


def test_certificat_meme_regle(service, monkeypatch):
    appels = []
    monkeypatch.setattr(service.socle, 'moteur', types.SimpleNamespace(actif=lambda: True, appeler=lambda a, **k: appels.append(a) or {'change': True}))
    b = {'cert': '-----BEGIN CERTIFICATE-----\nx', 'key': '-----BEGIN PRIVATE KEY-----\nx', 'reauth_password': PW}
    with travaux.en_cours('cartouches'):
        r = service.put('/api/v1/system/tls', json=b)
        assert r.status_code == 409 and not appels, r.text
    assert service.put('/api/v1/system/tls', json={**b, 'reauth_password': 'faux'}).status_code == 401 and not appels
    assert service.put('/api/v1/system/tls', json=b).json() == {'imported': True, 'restart': True} and appels == ['certificat_reprendre']


def test_travail_bloque_ne_retient_plus_les_autres(service):
    with travaux.en_cours('systeme'):
        n = next(iter(travaux._ici))
        travaux._ici[n] = ('systeme', time.monotonic() - travaux.TRAVAUX['systeme']['duree'] - 1, False)
        with travaux.en_cours('restauration', seul=True):
            pass
    with pytest.raises(ValueError):
        with travaux.en_cours('inconnu'):
            pass


def test_sante(service, monkeypatch):
    """Base, fichiers et tâches de fond du service ; fichier abîmé ou tâche morte : 503."""
    r = service.get('/api/v1/health')
    assert r.status_code == 200 and r.json()['ok'] and r.json()['version'] == __version__
    service.app.state.fils = [threading.Thread(target=lambda: None)]        # jamais démarré : mort
    assert service.get('/api/v1/health').status_code == 503
    service.app.state.fils = []
    with monkeypatch.context() as mp:
        mp.setattr(store, 'load_config', lambda: 1 / 0)
        assert service.get('/api/v1/health').status_code == 503
    assert service.get('/api/v1/health').status_code == 200
