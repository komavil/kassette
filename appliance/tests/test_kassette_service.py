# SPDX-License-Identifier: AGPL-3.0-or-later
"""Le vrai service (kassette.main) contre le vrai moteur root et le vrai socle (partitions dans un dossier) : configuration signée,
sauvegarde restaurée, certificat. Un appel de `service()` = un démarrage de la machine ; le moteur des bandes est simulé."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from test_acces_scelles import MDP, machine  # noqa: F401
from test_appliance import IDENTITE, env, module, signer  # noqa: F401

PHRASE = 'phrase-de-passe-exemple'
SECRET = 'mot-de-passe-de-l-appliance'
IQN = 'iqn.2024-01.lab.exemple:a'
DEBUT = '''
import json, os, sys, threading
from kassette.api import agent
def moteur(op, timeout=300, **k):
    return {'status': {'units': {}, 'libraries': [{'inventory': None} for _ in k.get('libraries') or []], 'fabrics': {}, 'disk': {}, 'mhvtl_version': ''}, 'system_info': {}, 'journal': []}.get(op, {'ok': True})
agent.call = moteur
from fastapi.testclient import TestClient
from kassette import main
from kassette.api import appbackup_svc, etat, store
S, out = main.socle, []
c = TestClient(main.app, headers={'X-Requested-With': 'kassette'}, base_url='https://testserver')
MDP, PHRASE = sys.argv[1:3]
ARGS = json.loads(sys.argv[3])
SECRET = 'mot-de-passe-de-l-appliance'

def entrer(mdp=MDP):
    return c.post('/api/v1/auth/login', json={'username': 'chef', 'password': mdp}).status_code

def demander(nom):
    return c.post('/api/v1/libraries', json={'name': nom, 'drives': 1, 'slots': 4, 'cartridges': 0, 'initiators': [{'iqn': ARGS[0], 'chap': True}]})

def creer(nom):
    r = demander(nom)
    assert r.status_code == 200, r.text
    return r.json()

def noms():
    return [x.name for x in store.load_config().libraries]
with c:
'''


@pytest.fixture
def kassette(machine):  # noqa: F811
    m = machine.m
    faux = m._run                                 # openssl est le vrai, tout autre geste de root reste simulé
    m._run = lambda cmd, timeout=60, entree=None, brut=False: subprocess.run(cmd, input=entree, text=True, capture_output=True) \
        if cmd[0] == 'openssl' else faux(cmd, timeout, entree, brut)
    signer(m, {'identite': IDENTITE})
    m.GID = os.getgid()

    def service(code: str, *args, muet=False):
        e = machine.env() | {'KASSETTE_SOCLE_SOCK': '/nulle/part' if muet else machine.sock, 'KASSETTE_SCHEDULER': '0'}
        (machine.t / 'session.key').unlink(missing_ok=True)
        corps = ''.join(f'    {x}\n' for x in code.strip().splitlines())
        p = subprocess.run([sys.executable, '-c', DEBUT + corps + "print('\\n' + json.dumps(out, default=str))", MDP, PHRASE, json.dumps([IQN, *args])],
                           text=True, capture_output=True, env=e, cwd=machine.t, timeout=100)
        assert p.returncode == 0, p.stderr[-3000:]
        return json.loads(p.stdout.strip().split('\n')[-1])
    service.machine = machine
    service.version = lambda: module('cycle').signee()
    service.noms = lambda: [x['name'] for x in m.FORMAT.valider(service.version().config)['libraries']]
    return service


def test_aucune_version_au_demarrage_une_par_changement(kassette):
    n = kassette.version().n
    for _ in range(2):
        assert kassette("out.append(store.enregistreur.connues is not None)") == [True]
    assert kassette.version().n == n
    kassette("assert entrer() == 200\ncreer('lib1')")
    assert kassette.version().n == n + 1 and kassette.noms() == ['lib1']
    kassette("out.append(noms())\nassert entrer() == 200\nout.append(c.get('/api/v1/status').status_code)")
    assert kassette.version().n == n + 1
    kassette("assert entrer() == 200\nr = c.put('/api/v1/settings', json={'iscsi': {'allowed_networks': ['192.0.2.0/24']}, 'reauth_password': MDP})\nassert r.status_code == 200, r.text")
    v = kassette.version()
    assert v.n == n + 2 and v.config['iscsi']['allowed_networks'] == ['192.0.2.0/24']
    secrets = json.loads((kassette.machine.d / 'secrets.json').read_text())['chap']
    assert secrets and not any(x in json.dumps(v.config) for x in secrets.values())


def test_donnees_changees_hors_de_l_interface(kassette):
    """Initiateur ajouté sur le disque de données machine éteinte : ni signé, ni corrigé, et aucun changement accepté avant un choix."""
    kassette("assert entrer() == 200\ncreer('lib1')")
    n, f = kassette.version().n, kassette.machine.d / 'config.json'
    d = json.loads(f.read_text())
    d['libraries'][0]['demo_mode'] = True
    f.write_text(json.dumps(d))
    r = kassette("""
out.append(store.enregistreur.connues)
assert entrer() == 200
r = demander('lib2')
out += [r.status_code, r.json()['detail'], noms()]
""")
    assert r[0] is None and r[1] == 409 and ('Système immuable' in r[2] or 'Immutable system' in r[2]) and r[3] == ['lib1']
    assert kassette.version().n == n and json.loads(f.read_text())['libraries'][0]['demo_mode'] is True


def test_moteur_muet_rien_n_est_change(kassette):
    r = kassette("assert entrer() == 200\nr = demander('lib1')\nout += [r.status_code, noms()]", muet=True)
    assert r[0] in (409, 502, 503, 504) and r[1] == []


def test_restauration_signee_et_scellee(kassette):
    nom, = kassette("assert entrer() == 200\ncreer('lib1')\nout.append(c.post('/api/v1/appbackup/run', json={'passphrase': PHRASE, 'wait': True, 'reauth_password': MDP}).json()['file'])")
    nouveau = 'Nouveau-exemple-56'
    kassette("assert entrer() == 200\ncreer('lib2')\n"
             f"assert c.post('/api/v1/me/password', json={{'current': MDP, 'password': '{nouveau}', 'confirmation': '{nouveau}'}}).status_code == 200")
    n = kassette.version().n
    assert kassette.noms() == ['lib1', 'lib2']
    r = kassette(f"assert entrer('{nouveau}') == 200\n"
                 f"r = c.post('/api/v1/appbackup/restore', json={{'name': ARGS[1], 'passphrase': PHRASE, 'reauth_password': '{nouveau}'}})\n"
                 "out += [r.status_code, r.json(), noms(), entrer()]", nom)
    assert r[0] == 200 and 'access_error' not in r[1] and r[2:] == [['lib1'], 200], r
    assert kassette.version().n == n + 1 and kassette.noms() == ['lib1']
    assert kassette(f"out.append([noms(), entrer(), entrer('{nouveau}'), store.enregistreur.connues is not None])") == [[['lib1'], 200, 401, True]]
    assert kassette.version().n == n + 1 and not kassette.machine.alerte()


def test_certificat_importe_par_root(kassette, tmp_path):
    kassette.machine.m.confirmation_definir(SECRET, 'essai')
    kassette.machine.m.socle().VERIFICATEUR = kassette.machine.m.verificateur          # comme l'agent root au démarrage
    def paire(nom):
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2', '-subj',
                        f'/CN={nom}', '-keyout', tmp_path / f'{nom}.k', '-out', tmp_path / f'{nom}.c'], check=True, capture_output=True)
        return (tmp_path / f'{nom}.c').read_text(), (tmp_path / f'{nom}.k').read_text()
    (cert, cle), (_, autre) = paire('a'), paire('b')
    r = kassette('''
assert entrer() == 200
m = S.moteur.appeler('config_courante')['config']['identite']['hostname']
p = lambda k, mdp: c.post('/api/v1/immuable/certificat', json={'certificat': ARGS[1], 'cle': k, 'machine': m, 'secret': mdp})
out += [p(ARGS[2], 'faux').status_code, p(ARGS[3], SECRET).status_code]
out += [p(ARGS[2], SECRET).status_code]
''', cert, cle, autre)
    assert r == [409, 409, 200], r
    tls = Path(kassette.machine.m.TLS)
    assert (tls / 'cert.pem').read_text().strip() == cert.strip() and (tls / 'key.pem').stat().st_mode & 0o777 == 0o640


def test_extinction_demandee_a_root(kassette):
    """Sans le mot de passe de l'appliance, rien ne s'éteint."""
    kassette.machine.m.confirmation_definir(SECRET, 'essai')
    kassette.machine.m.socle().VERIFICATEUR = kassette.machine.m.verificateur
    r = kassette("assert entrer() == 200\nr = c.post('/api/v1/immuable/eteindre', json={'machine': 'kassette-01a', 'secret': 'faux'})\nout += [r.status_code, r.json()]")
    assert r[0] in (401, 403, 409), r
