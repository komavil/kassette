#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Parcours et captures de l'interface (écrans de kassette et écrans communs de ksocle) dans un navigateur sans affichage,
sans aucune machine kassette : service lancé sur 127.0.0.1, dossier temporaire, configuration d'exemple, moteur root simulé.

Contrôle à chaque écran : aucune erreur JavaScript, aucune réponse 404 ou 5xx, aucun débordement horizontal, aucun texte
manquant, textes de 12 px au moins ; puis le bouton OIDC sous le formulaire et l'assistant de premier démarrage de bout en bout.

Usage : <python avec playwright, fastapi, uvicorn> tools/captures-administration.py [sortie] [--doc]
          --doc : images du README recopiées ensuite dans docs/screenshots
        KASSETTE_ADMIN_PASSWORD=… … tools/captures-administration.py --url https://<appliance> [sortie]   appliance déployée :
          connexion puis tous les écrans, sans rien modifier (compte KASSETTE_ADMIN_USER, « kassette-admin » par défaut ;
          code TOTP calculé depuis le fichier $KASSETTE_TOTP_FICHIER si le compte en a un)
Sortie par défaut : ~/captures/kassette/admin-ksocle. Code de sortie 1 si un contrôle échoue. Chaque image est à relire à l'œil."""
import glob
import json
import os
import re
import shutil
import socket
import sys
import tempfile
import threading
import time

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RACINE)
DISTANT = sys.argv.pop(sys.argv.index('--url') + 1).rstrip('/') if '--url' in sys.argv else ''
if DISTANT:
    sys.argv.remove('--url')
DOC = '--doc' in sys.argv
if DOC:
    sys.argv.remove('--doc')
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser('~/captures/kassette/admin-ksocle')
TMP = tempfile.mkdtemp(prefix='kassette-captures-')
os.environ.update(KASSETTE_SCHEDULER='0', KASSETTE_CLE_SESSION=os.path.join(TMP, 'session.key'))

import uvicorn  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

import kassette  # noqa: E402,F401 - rend ksocle (kassette/_vendor) importable
from kassette import configfile  # noqa: E402
from kassette.api import agent, main as service, store  # noqa: E402
from kassette.model import Secrets  # noqa: E402

sys.path.insert(0, os.path.join(RACINE, 'appliance'))
import kassette_socle  # noqa: E402,F401 - déclaration de l'appliance
from ksocle.appliance import moteur as m  # noqa: E402

m.SOCLE_PY = os.path.join(RACINE, 'appliance', 'socle-immuable', 'bin', 'socle.py')

MDP = os.environ['KASSETTE_ADMIN_PASSWORD'] if DISTANT else 'Demonstration-locale-1'
UTILISATEUR = os.environ.get('KASSETTE_ADMIN_USER', 'kassette-admin')
ECRANS = ['', 'libraries', 'library/10', 'journal', 'ports', 'access', 'settings', 'setup', 'system', 'immuable', 'security', 'config',
          'appbackup', 'alerts', 'logs', 'audit', 'about']
MANQUES = ('cnx.', 'wiz.', 'undefined', 'NaN', '{0}', '{n}', 'ka.', 'imm_', 'ab_', 'adm.', '[object')
echecs = []
CONTROLES = """() => {
  const r = {deborde: document.documentElement.scrollWidth - innerWidth, petits: [], large: ''};
  if (r.deborde > 1) for (const e of document.querySelectorAll('body *')) { const x = e.getBoundingClientRect();
    if (x.right > innerWidth + 1 && x.width) r.large = e.tagName + '.' + (e.getAttribute('class') || e.id) + ' (' + Math.round(x.right) + ')'; }
  const w = document.createTreeWalker(document.querySelector('#main') || document.body, NodeFilter.SHOW_TEXT);
  while (w.nextNode()) { const e = w.currentNode.parentElement;
    if (!w.currentNode.textContent.trim() || !e.checkVisibility() || e.closest('svg, script, style, option')) continue;
    if (parseFloat(getComputedStyle(e).fontSize) < 12) r.petits.push(w.currentNode.textContent.trim().slice(0, 40)); }
  return r; }"""


def verifie(cond, msg):
    if not cond:
        echecs.append(msg)
        print('ÉCHEC', msg, flush=True)


# ================================================================================================ instance locale
T = int(time.time())
ETAT = {'actif': True, 'hostname': 'kassette-demo', 'version': '0.0.3', 'essai': False, 'secours': False, 'propres': [],
        'emplacements': [{'partition': '/dev/sda2', 'version': '0.0.3', 'en_service': True}, {'partition': '/dev/sda3', 'vide': True}],
        'integrite': {'ok': True, 'ts': T - 1500}, 'alertes': {}, 'conf': {'partition': '/dev/sda5', 'taille': 480 << 20, 'libre': 455 << 20},
        'donnees': {'partition': '/dev/sdb1', 'taille': 100 << 30, 'libre': 59 << 30, 'lie': '5f0c3a9e-7b12-4d6e-9a41-2c8e6d1f0b37', 'jeton': True,
                    'refuse': None, 'candidats': 1},
        'config': {'n': 3, 'refusees': [], 'cle_absente': False, 'indisponible': False, 'echec_enregistrement': None},
        'deux_images': {'support': 'courante', 'compatibilite': {'ok': True}, 'en_attente': [], 'socle_seul': False, 'images': [
            {'couche': 'socle', 'version': '0.0.3', 'noyau': '6.12.74+deb13-amd64'},
            {'couche': 'appli', 'nom': 'kassette', 'version': '0.0.1-alpha', 'ksocle': '0.6.0', 'autre_version': '0.0.2-alpha', 'socle_min': '0.0.3',
             'socle_max': '0.0.3', 'emplacements': [{'version': '0.0.1-alpha', 'en_service': True}, {'version': '0.0.2-alpha'}]}]}}
VERSIONS = [{'n': n, 'valide': True, 'raison': None, 'courante': n == 3, 'ts': T - age, 'auteur': a, 'motif': mo} for n, a, mo, age in (
    (3, 'kassette-admin', 'modifiée depuis l\'interface', 7200), (2, 'console', 'console : IPv4', 3 * 86400), (1, 'kassette', 'premier démarrage', 9 * 86400))]
VOIE = {'attente': {'couche': 'appli', 'nom': 'kassette', 'de': '0.0.1-alpha', 'version': '0.0.2-alpha', 'paire': '0.0.3:0.0.2-alpha'},
        'permises': ['services', 'kexec', 'complet'], 'occupe': ['sauvegarde en cours'], 'bloques': [], 'pause': False,
        'reglages': {'services': True, 'kexec': True}, 'a_prouver': None, 'kexec_materiel': None, 'suivi': None, 'historique': []}


CRT = {'sujet': 'CN=kassette-demo', 'emetteur': 'CN=kassette-demo', 'autosigne': True, 'fin': '2029-03-09 08:00:00', 'noms': ['kassette-demo', '192.0.2.20'],
       'sha256': ':'.join(['1A', 'C9', '5E', '07'] * 8)}


def immuable(route, langue):
    """Page Système immuable : réponses inventées, passées par la vraie traduction du moteur root."""
    chemin = route.request.url.split('/api/v1/immuable', 1)[1].split('?')[0]
    corps, action = {'': (ETAT, 'etat'), '/config': (VERSIONS, 'config_liste'), '/maj': ({'etat': 'inactive', 'envoyes': []}, 'maj_statut'),
                     '/voie': (VOIE, 'voie_etat'), '/certificat': (CRT, 'certificat_lire')}.get(chemin, ([], None))
    if action:
        corps = m.traduire({'ok': True, 'result': corps}, action, langue)['result']
    if chemin == '/config':
        corps = {'versions': corps, 'courante': {'n': 3, 'config': {'syslog': 'journal.exemple.lan:514', 'langue': langue}}}
    route.fulfill(status=200, content_type='application/json', body=json.dumps(corps))


def moteur(cfg):
    """Moteur root simulé : bibliothèques de la configuration d'exemple, une cartouche dans le premier lecteur."""
    def bibliotheque(lib):
        cartes = {c.slot: c.barcode for c in lib.cartridges if c.slot}
        sorti = cartes.pop(1, None)
        return {'id': lib.id, 'changer': {'sg': '/dev/sg1'}, 'error': None, 'inventory': {
            'slots': [{'element': n, 'full': n in cartes, 'barcode': cartes.get(n)} for n in range(1, lib.slots + 1)],
            'drives': [{'index': n, 'full': n == 0, 'barcode': sorti if n == 0 else None, 'from_slot': 1 if n == 0 else None} for n in range(lib.drives)],
            'map': [{'element': lib.slots + n, 'full': False, 'barcode': None} for n in range(1, lib.map_slots + 1)]}}

    cibles = [{'id': lib.id, 'wwn': f'iqn.2026-01.lan.exemple.kassette:{lib.name}', 'enabled': True,
               'luns': [{'lun': n, 'backstore': f'vtl{lib.id + n}'} for n in range(lib.drives + 1)],
               'initiators': [{'name': i.iqn, 'logged_in': lib.id == 10} for i in lib.initiators]} for lib in cfg.libraries]
    unites = {f'{"vtltape" if n else "vtllibrary"}@{lib.id + n}.service': 'running' for lib in cfg.libraries for n in range(lib.drives + 1)}

    def appel(op, timeout=300, **kw):
        if op == 'status':
            ids = [x['id'] for x in kw.get('libraries') or []]
            return {'units': {**unites, 'mhvtl-fabrics.service': 'active'}, 'fabrics': {'targets': cibles}, 'mhvtl_version': '1.80',
                    'libraries': [bibliotheque(x) for x in cfg.libraries if x.id in ids],
                    'disk': {'path': '/var/lib/kassette/cartouches', 'total': 200 << 30, 'used': 41 << 30, 'free': 159 << 30}}
        return {'fabrics_status': {'targets': cibles}, 
                'media_list': [{'barcode': c.barcode, 'disk_bytes': n << 28} for lib in cfg.libraries if lib.id == kw.get('lib_id') for n, c in enumerate(lib.cartridges)],
                'journal': [{'ts': (1798000000 + n) * 1000000, 'prio': 6, 'unit': 'vtllibrary@10.service', 'ident': 'vtllibrary',
                             'msg': f'CDB (12) a5 00 00 00 00 {n:02x} 00 00 00 00 00 00 : MOVE MEDIUM'} for n in range(40)],
                'system_info': {'hostname': 'kassette-demo', 'os': 'Debian GNU/Linux 13', 'kernel': '6.12.74+deb13-amd64', 'uptime': 6 * 86400,
                                'load': [0.08, 0.05, 0.01], 'mem_total': 4 << 30, 'mem_available': 3 << 30, 'time_synced': True,
                                'addresses': [{'interface': 'ens192', 'address': '192.0.2.20/24'}]}}.get(op, {'ok': True})
    return appel


def instance(dossier, port, enrolee=True):
    os.makedirs(dossier)
    store.DIR = dossier
    socket.gethostname = lambda: 'kassette-demo'           # jamais le nom de la machine qui prend les captures
    cfg, _ = configfile.parse(open(os.path.join(RACINE, 'docs', 'exemples', 'kassette-config-exemple.yaml'), encoding='utf-8').read(),
                              'exemple-phrase-de-passe')
    agent.call = moteur(cfg)
    store.save_config(cfg)
    store.save_secrets(Secrets(chap={f'{lib.id}/{i.iqn}': 'demonstration-chap' for lib in cfg.libraries for i in lib.initiators}))
    app = service.creer()
    if enrolee:
        app.state.socle.acces.creer_local(UTILISATEUR, MDP, 'admin', False, MDP)
    srv = uvicorn.Server(uvicorn.Config(app, host='127.0.0.1', port=port, log_level='warning'))
    threading.Thread(target=srv.run, daemon=True).start()
    while not srv.started:
        time.sleep(0.05)
    return app.state.socle, srv


# ================================================================================================ navigateur
def a_jour(route):
    """Vérification des mises à jour sans réseau : dernière version = celle de l'instance."""
    r = route.fetch()
    j = r.json()
    m = (j.get('maj') or j) if isinstance(j, dict) else {}
    if m.get('erreur'):
        m.update(erreur=None, derniere=m['actuelle'], maj_disponible=False)
    if 'immutable' in j:
        j['immutable'] = True
    route.fulfill(response=r, json=j)


CERTIFICAT = {'subject': 'CN=kassette-demo', 'issuer': 'CN=kassette-demo', 'self_signed': True, 'not_before': T - 86400, 'not_after': T + 800 * 86400,
              'sha256': ':'.join(['1A', 'C9', '5E', '07'] * 8), 'san': ['kassette-demo', '192.0.2.20']}


class Nav:
    def __init__(self, b, url, langue, theme, large=1440):
        self.n, self.url = f'{langue}-{theme}' + ('-telephone' if large < 600 else ''), url
        self.ctx = b.new_context(ignore_https_errors=bool(DISTANT), viewport={'width': large, 'height': 900},
                                 locale='fr-FR' if langue == 'fr' else 'en-GB', timezone_id='Europe/Paris',
                                 color_scheme='dark' if theme == 'sombre' else 'light')
        self.p = self.ctx.new_page()
        if not DISTANT:
            self.p.route(re.compile(r'/api/v1/about$'), a_jour)
            self.p.route('**/api/v1/system/tls', lambda x: x.fulfill(json=CERTIFICAT))
            self.p.route('**/api/v1/immuable**', lambda x: immuable(x, langue))
        self.p.on('pageerror', lambda e: verifie(False, f'{self.n} {self.p.url} : JavaScript : {e}'))
        self.p.on('console', lambda m: verifie(m.type != 'error' or 'status of 401' in m.text, f'{self.n} {self.p.url} : console : {m.text}'))
        self.p.on('response', lambda r: verifie(r.status < 500 and r.status != 404, f'{self.n} : {r.status} {r.url}'))

    def controle(self, nom):
        r = self.p.evaluate(CONTROLES)
        verifie(r['deborde'] <= 1, f'{self.n} {nom} : débordement de {r["deborde"]} px, {r["large"]}')
        verifie(not r['petits'], f'{self.n} {nom} : texte < 12 px : {r["petits"][:4]}')
        t = self.p.inner_text('body')
        for x in MANQUES:
            verifie(x not in t, f'{self.n} {nom} : « {x} » affiché : {t[max(0, t.find(x) - 40):t.find(x) + 40]!r}')
        vides = self.p.evaluate("""() => { const r = [], w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
          while (w.nextNode()) if (['null', 'undefined', 'false', 'true'].includes(w.currentNode.textContent.trim())
            && w.currentNode.parentElement.checkVisibility()) r.push(w.currentNode.parentElement.outerHTML.slice(0, 120)); return r; }""")
        verifie(not vides, f'{self.n} {nom} : valeur vide affichée : {vides[:3]}')
        verifie('des deux images indisponible' not in t and 'two images unavailable' not in t, f'{self.n} {nom} : état des deux images absent')

    def image(self, nom):
        self.controle(nom)
        self.p.screenshot(path=os.path.join(OUT, f'{nom}-{self.n}.png'), full_page=True)

    def connexion(self):
        self.p.goto(self.url + '/')
        self.p.wait_for_selector('.auth-card form')
        self.image('connexion')
        self.p.locator('.auth-card input[autocomplete="username"]').fill(UTILISATEUR)
        self.p.locator('.auth-card input[type="password"]').fill(MDP)
        self.p.locator('.auth-card button[type="submit"]').first.click()
        code = self.p.locator('.auth-card input[autocomplete="one-time-code"]')
        self.p.wait_for_selector('#main .page, .auth-card input[autocomplete="one-time-code"]')
        if code.count():
            from ksocle.admin.acces import totp_a
            code.fill(totp_a(open(os.environ['KASSETTE_TOTP_FICHIER']).read().strip(), int(time.time())))
            self.p.locator('.auth-card button[type="submit"]').first.click()
            self.p.wait_for_selector('#main .page')

    def ecrans(self):
        for e in ECRANS:
            if DISTANT and e == 'library/10':
                continue
            self.p.goto(f'{self.url}/#/{e}')
            self.p.wait_for_selector('#main .page h1')
            self.p.wait_for_selector('#main .chargement, #main p.loading', state='detached')
            self.p.wait_for_load_state('networkidle')
            verifie(not self.p.locator('#main .erreur-carte').count(), f'{self.n} {e} : erreur affichée')
            verifie(not self.p.locator('.toast').filter(visible=True).count(), f'{self.n} {e} : message affiché')
            if e == 'about':                                  # carte propre à kassette sous la carte commune
                self.p.wait_for_selector('#main .ka .kv')
            self.image((e or 'tableau').replace('/', '-').replace('?t=', '-'))
        self.p.goto(self.url + '/#/access')
        self.p.wait_for_selector('#main [role="tab"]')
        for o in range(1, self.p.locator('#main [role="tab"]').count()):
            self.p.locator('#main [role="tab"]').nth(o).click()
            self.image(f'access-onglet-{o + 1}')
        if not DISTANT:
            self.dialogues()
        if self.p.viewport_size['width'] < 600:
            self.p.click('#nav-toggle')
            self.immobile()
            self.p.screenshot(path=os.path.join(OUT, f'menu-{self.n}.png'))
            self.p.locator('#nav-scrim').click(position={'x': 380, 'y': 500})
        self.immobile()
        self.p.locator('.ks-aide-btn').click()
        self.immobile()
        self.p.screenshot(path=os.path.join(OUT, f'menu-aide-{self.n}.png'))

    def immobile(self):
        """Fin des transitions en cours (menu qui glisse), hors animations sans fin."""
        self.p.evaluate('''() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))).then(() => Promise.all(
          document.getAnimations().filter(a => a.effect.getComputedTiming().iterations !== Infinity).map(a => a.finished.catch(() => 0))))''')

    def dialogues(self):
        """Nouvelle bibliothèque, preuve d'identité redemandée (secrets CHAP)."""
        p = self.p
        p.goto(self.url + '/#/libraries')
        p.locator('#main .btn-primary').first.click()
        p.wait_for_selector('.dlg form')
        self.image('dialogue-bibliotheque')
        p.keyboard.press('Escape')
        p.wait_for_selector('.dlg', state='detached')
        p.goto(self.url + '/#/library/20')
        p.locator('#lib-iscsi .btn').click()
        p.locator('.dlg form button[type="submit"]').click()
        p.wait_for_selector('.dlg input[type="password"]')
        self.image('dialogue-preuve')
        p.locator('.dlg input[type="password"]').fill(MDP)
        p.locator('.dlg input[type="password"]').press('Enter')
        p.wait_for_selector('.dlg .secret')
        self.image('dialogue-chap')
        p.locator('.dlg .btn').last.click()
        p.wait_for_selector('.dlg', state='detached')
        # preuve redemandée pour ce qui emporte les secrets : export avec phrase, phrase de la sauvegarde ; abandon sans message
        p.goto(self.url + '/#/config')
        p.locator('#main [name="passphrase"]').first.fill('phrase-exemple-0001')
        p.locator('#main form button[type="submit"]').first.click()
        p.wait_for_selector('.dlg input[type="password"]')
        self.image('dialogue-preuve-export')
        with p.expect_download():
            p.locator('.dlg input[type="password"]').fill(MDP)
            p.locator('.dlg input[type="password"]').press('Enter')
        p.wait_for_selector('.dlg', state='detached')
        p.goto(self.url + '/#/appbackup')
        p.wait_for_selector('#main [name="passphrase2"]')
        f = p.locator('#main form').filter(has=p.locator('[name="passphrase2"]'))
        for n in ('passphrase', 'passphrase2'):
            f.locator(f'[name="{n}"]').fill('phrase-exemple-0001')
        f.locator('button[type="submit"]').click()
        p.wait_for_selector('.dlg input[type="password"]')
        self.image('dialogue-preuve-sauvegarde')
        p.keyboard.press('Escape')
        p.wait_for_selector('.dlg', state='detached')


def assistant(nav, socle):
    p = nav.p
    p.goto(nav.url + '/')
    p.wait_for_selector('#w-code')
    nav.image('assistant-1-code')
    p.fill('#w-code', socle.acces.code_enrolement())
    p.click('#w-f button[type="submit"]')
    p.wait_for_selector('#w-u')
    nav.image('assistant-2-compte')
    p.click('#w-restau')
    p.wait_for_selector('.ka .restore')
    nav.image('assistant-restaurer')
    p.locator('.ka .actions.left .btn').last.click()
    p.wait_for_selector('#w-u')
    p.fill('#w-u', 'ops-admin')
    p.fill('#w-p', MDP)
    p.fill('#w-p2', MDP)
    p.set_checked('#w-totp', False)
    p.click('#w-f button[type="submit"]')
    p.wait_for_selector('.ka [name="passphrase2"]')
    nav.image('assistant-3-sauvegarde')
    p.locator('.wiz-main .btn', has_text='Plus tard').first.click()
    p.wait_for_selector('.ka [name="passphrase2"]', state='detached')
    nav.image('assistant-4-acces')
    p.locator('.wiz-main .btn-ghost').last.click()
    p.wait_for_load_state('networkidle')
    nav.image('assistant-5-fin')
    p.locator('.wiz-main .btn-primary').last.click()
    p.wait_for_selector('#main .page')


def main():
    os.makedirs(OUT, exist_ok=True)
    exe = (glob.glob(os.path.expanduser('~/.cache/ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell')) or [None])[0]
    try:
        with sync_playwright() as pw:
            b = pw.chromium.launch(executable_path=exe, args=['--no-sandbox'])
            if DISTANT:
                nav = Nav(b, DISTANT, 'fr', 'sombre')          # une seule connexion : un code TOTP ne sert qu'une fois
                nav.connexion()
                nav.ecrans()
                return bilan()
            url = 'http://localhost:19147'
            socle, srv = instance(os.path.join(TMP, 'a'), 19147)
            for langue, theme, large in (('fr', 'sombre', 1440), ('en', 'clair', 1440), ('en', 'sombre', 1440), ('fr', 'clair', 390), ('en', 'sombre', 390)):
                nav = Nav(b, url, langue, theme, large)
                nav.connexion()
                nav.ecrans()
                nav.ctx.close()
            # bouton OIDC sous le formulaire
            socle.acces.poser_oidc({'actif': True, 'fournisseur': 'keycloak', 'emetteur': 'https://sso.exemple.lan/realms/exemple',
                                    'client_id': 'kassette', 'secret': 'secret-de-demonstration', 'groupes_admin': ['kassette-admins'],
                                    'url_publique': 'https://kassette.exemple.lan'})
            nav = Nav(b, url, 'fr', 'sombre')
            nav.p.goto(url + '/')
            nav.p.wait_for_selector('.auth-card .btn-oidc')
            verifie(nav.p.evaluate("document.querySelector('.btn-oidc').getBoundingClientRect().top > document.querySelector('.auth-card form').getBoundingClientRect().bottom - 1"),
                    'bouton OIDC au-dessus du formulaire')
            nav.image('connexion-oidc')
            nav.ctx.close()
            srv.should_exit = True
            socle, srv = instance(os.path.join(TMP, 'b'), 19148, enrolee=False)
            nav = Nav(b, 'http://localhost:19148', 'fr', 'sombre')
            assistant(nav, socle)
            nav.ctx.close()
            srv.should_exit = True
            return bilan()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)


# image du README → écran de ce parcours
IMAGES_DOC = {'robot': 'library-10', 'dashboard': 'tableau', 'scsi-journal': 'journal', 'immutable': 'immuable'}


def bilan():
    if DOC and not echecs:
        d = os.path.join(RACINE, 'docs', 'screenshots')
        for f in sorted(glob.glob(d + '/*.png')):
            nom, theme, langue = os.path.basename(f)[:-4].rsplit('-', 2)
            shutil.copyfile(os.path.join(OUT, f"{IMAGES_DOC.get(nom, nom)}-{langue}-{'sombre' if theme == 'dark' else 'clair'}.png"), f)
            if nom == 'robot':                   # page d'accueil du dépôt : vue du robot seule, lisible
                from PIL import Image
                i = Image.open(f)
                i.crop((0, 0, i.width, min(i.height, 1040))).save(f, optimize=True)
    print(f'{len(glob.glob(OUT + "/*.png"))} captures dans {OUT} ; {len(echecs)} écart(s)')
    return 1 if echecs else 0


if __name__ == '__main__':
    code = main()
    sys.stdout.flush()
    os._exit(code)
