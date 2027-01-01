"""Interface sur la coquille commune de ksocle : fichiers servis depuis la copie figée kassette/_vendor, sans code recopié
dans les statiques de kassette ; écrans, menu et étapes du premier démarrage donnés à la coquille ; rien de l'ancienne
interface ne manque ; page Sécurité commune : jamais « 0 » en vert sans comparaison."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from conftest import ouvrir

RACINE = Path(__file__).resolve().parents[2]
STATIC = RACINE / 'kassette' / 'api' / 'static'
WEB = RACINE / 'kassette' / '_vendor' / 'ksocle' / 'web'
APP = (STATIC / 'app.js').read_text(encoding='utf-8')
HTML = (STATIC / 'index.html').read_text(encoding='utf-8')
I18N = (STATIC / 'i18n.js').read_text(encoding='utf-8')
COMMUNS = ('langue.js', 'noyau.js', 'i18n.js', 'aide.js', 'setup.js', 'socle.js', 'coquille.js')
node = pytest.mark.skipif(not shutil.which('node'), reason='Node.js absent')


@pytest.fixture()
def client(monkeypatch, tmp_path):
    return ouvrir(monkeypatch, tmp_path)


def test_fichiers_ksocle_servis_depuis_la_copie_figee(client):
    import ksocle
    assert ksocle.__version__ == '0.6.0' and ksocle.integrite()['ok']
    web = Path(ksocle.chemin_web())
    for nom in ('prefs.js', *COMMUNS, 'socle.css', 'aide.css', 'setup.css', 'coquille.css'):
        r = client.get('/static/socle/' + nom)
        assert r.status_code == 200 and r.content == (web / 'socle' / nom).read_bytes(), nom
    r = client.get('/static/charte/charte.css')
    assert r.content == (web / 'charte' / 'charte.css').read_bytes() and r.headers['content-type'].startswith('text/css')
    for refuse in ('socle/inconnu.js', 'charte/exemple.html', 'charte/setup-exemple.js', 'autre/charte.css', 'socle/..%2F..%2F__init__.py'):
        assert client.get('/static/' + refuse).status_code == 404, refuse
    for nom in ('prefs.js', 'noyau.js', 'aide.js', 'aide.css', 'socle.js', 'socle.css', 'coquille.js', 'charte.css', 'theme.js'):   # rien de recopié à la main
        assert not (STATIC / nom).exists()


def test_index_charge_la_coquille_avant_app(client):
    for f in ('charte/charte', 'socle/socle', 'socle/aide', 'socle/setup', 'socle/coquille', 'styles'):
        assert f'<link rel="stylesheet" href="/static/{f}.css">' in HTML
    ordre = ['socle/prefs.js', *('socle/' + x for x in COMMUNS), 'ports-data.js', 'ports-view.js', 'i18n.js', 'app.js']
    i = [HTML.index(f'<script src="/static/{f}"></script>') for f in ordre]
    assert i == sorted(i) and i[0] < HTML.index('</head>') and \
        HTML.index('/static/socle/socle.js') < HTML.index('/ksocle/appliance/immuable.js') < HTML.index('/static/app.js')
    assert 'data-appli="kassette"' in HTML and not re.search(r'<script>|<style| style=| on\w+=', HTML)       # CSP sans « unsafe-inline »
    for chemin in re.findall(r'(?:src|href)="(/[^"]+)"', HTML):
        assert client.get(chemin).status_code == 200, chemin


def test_ecrans_donnes_a_la_coquille():
    bloc = APP[APP.index('  coquille({'):]
    for route in ("'': ecran(dashboard", 'libraries: ecran', 'library: ecran', 'journal: ecran', 'settings: ecran', 'system: ecran', 'config: ecran', 'appbackup: ecran', 'ports: {', 'about: '):
        assert route in bloc, route
    for page, role in (('settingsPage', 'admin'), ('configPage', 'admin'), ('appbackupPage', 'admin')):
        assert re.search(rf"ecran\({page}, '[\w.]+', '{role}'\)", bloc), page
    from kassette.administration import Administration
    etapes = re.findall(r"\{id: '(\w+)', titre: 'ka\.", APP)
    assert etapes == ['sauvegarde'] and all(e in (RACINE / 'kassette' / 'administration.py').read_text() for e in etapes) and Administration
    # rien de l'ancienne interface d'accès n'est resté à côté de celle du socle
    assert not re.search(r"askTotp|reauthField|/api/v1/access/(local|tokens|oidc|ad)|/api/v1/auth/login|/api/v1/security|/api/v1/alerts|/api/v1/audit|/api/v1/immuable/(?!propre/certificat_refaire)", APP)


def test_aucune_fonction_perdue():
    """Secrets CHAP, certificat, extinction, .kbak : gestes sensibles envoyés avec la preuve d'identité ou le mot de passe de l'appliance."""
    for x in ("(v.passphrase ? preuve : api)('POST', '/api/v1/config/file/export'", "(v.passphrase ? preuve : api)('POST', '/api/v1/appbackup/run'",
              "preuve('PUT', base + '/settings'", "+ '/chap')", "preuve('PUT', '/api/v1/system/tls'",
              "actionConfirmee(t('regen_selfsigned'), '/api/v1/immuable/propre/certificat_refaire'",
              "'/api/v1/system/poweroff', {machine: v.machine.trim(), secret: v.secret, forcer: v.forcer}",
              "preuve('POST', '/api/v1/config/file/apply'", "preuve('POST', '/api/v1/appbackup/restore'", "preuve('DELETE', '/api/v1/libraries/'"):
        assert x in APP, x


@node
@pytest.mark.parametrize('langue', ['fr', 'en'])
def test_securite_sans_comparaison_jamais_zero_en_vert(langue):
    """Sans base de failles (réglage d'usine), la page Sécurité commune dit « non vérifié », jamais « 0 » : calcul du
    compteur pris dans le code servi, et liste vide annoncée en vert seulement si tout a été comparé."""
    src = (WEB / 'socle' / 'socle.js').read_text(encoding='utf-8')
    calcul = '\n'.join(re.search(rf'  const {n} = .*', src).group(0) for n in ('couverture', 'compteCve'))
    cas = [[0, 0], [0, 400], [0, 412], [3, 400]]
    js = (f'const nf = String; {calcul}; process.stdout.write(JSON.stringify({json.dumps(cas)}.map(([v, n]) => '
          'compteCve({constats: [], inventaire: {total: 412}, couverture: {total: 412, compares: n}}, v))));')
    assert json.loads(subprocess.run(['node', '-e', js], capture_output=True, text=True, check=True).stdout) == ['—', '—', '0', '3']
    assert re.search(r'c\.complete \? `<div class="resultat ok sec-aucune">.*\n\s+: `<div class="resultat attention sec-aucune">', src)
    js = (f"global.document = {{documentElement: {{lang: '{langue}', dataset: {{appli: 'kassette'}}}}}}; (0, eval)(require('fs').readFileSync('{WEB}/socle/langue.js', 'utf8') + "
          f"require('fs').readFileSync('{WEB}/socle/i18n.js', 'utf8').replace(\"'use strict';\", '') + "
          "\"; process.stdout.write(JSON.stringify(['sec.non_verifie', 'sec.aucune_comparaison'].map(k => t(k, {m: 412}))));\");")
    non, aucune = json.loads(subprocess.run(['node', '-e', js], capture_output=True, text=True, check=True).stdout)
    assert {'fr': 'Non vérifié', 'en': 'Not verified'}[langue] in non and 'sec.' not in aucune and '0' not in aucune
