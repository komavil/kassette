# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance kassette, partie propre (appliance/kassette_socle) : bibliothèques et export iSCSI dans la configuration signée, bandes en
service pendant une mise en service, certificat, extinction, démarrage des bibliothèques, image et unités.

Lancer : python3 -m pytest appliance/tests -q (depuis la racine du dépôt)."""
from __future__ import annotations

import base64
import importlib
import json
import os
import re
import shlex
import subprocess
import types
from pathlib import Path

import pytest

from test_appliance import APPLIANCE, D, IDENTITE, SYSTEMD, app_conf, env, module, signer, unite  # noqa: F401  (fixture env)
from test_voies import banc, voie  # noqa: F401

RACINE = Path(__file__).resolve().parents[2]
IQN, AUTRE = 'iqn.2024-01.lab.exemple:a', 'iqn.2024-01.lab.exemple:intrus'
VIDE = {'iscsi': {'base_name': None, 'portals': [], 'allowed_networks': []}, 'libraries': []}


def bib(i=10, nom='lib1', ini=(IQN,), **k):
    from kassette.model import Library
    return Library(id=i, name=nom, serial=f'KS{i}', initiators=[{'iqn': x, 'chap_user': 'sauve'} for x in ini], **k).model_dump(mode='json')


def etat(*libs, **iscsi):
    return {'iscsi': {**VIDE['iscsi'], **iscsi}, 'libraries': list(libs)}


@pytest.fixture
def ln(env, monkeypatch):  # noqa: F811
    """(listes, moteur) ; `li.base` : ce que les données du service contiennent, `li.ordres` : commandes données à l'appli."""
    m = env[0]
    li = importlib.import_module('kassette_socle.listes')
    li.base, li.ordres = VIDE, []

    def ctl(cmd, entree=None, delai=25, reseau=False):
        li.ordres.append((cmd, entree, reseau))
        if cmd == 'listes-remettre':
            li.base = entree
            return {'ecarts': ['x']}
        return li.base
    monkeypatch.setattr(li, '_ctl', ctl)
    signer(m, {'identite': IDENTITE})
    return li, m


def signee():
    return module('cycle').signee()


# ============================================================================================== déclaration, image, unités
def test_declaration():
    assert (D.nom, D.uid, D.depot, D.unites) == ('kassette', 950, 'komavil/kassette', ('kassette-agent.service',))
    table = json.loads((RACINE / 'kassette/travaux.json').read_text())
    assert {n: t.duree for n, t in D.travaux.items()} == {n: t['duree'] for n, t in table.items()}


def test_droits_du_service():
    """Aucune capacité ; seuls assouplissements : netlink (smbclient) et les clients de la sauvegarde. /lib64 n'existe pas sur arm64."""
    assert set(D.assouplir) == {'RestrictAddressFamilies', 'ExecPaths'}
    chemins = D.assouplir['ExecPaths'][0].split()
    assert '-/lib64' in chemins and '/lib64' not in chemins and not {'/bin/sh', '/usr/bin/bash', '/usr/bin'} & set(chemins)
    assert D.assouplir['RestrictAddressFamilies'][0] == 'AF_UNIX AF_INET AF_INET6 AF_NETLINK'


def test_comptes_a_identifiants_fixes():
    t = (APPLIANCE / 'sysusers.d/00-kassette.conf').read_text()
    assert re.findall(r'(?m)^[gu] .*', t) == ['g kassette 950', 'u kassette 950:950 "kassette (service)" /var/lib/kassette /usr/sbin/nologin', 'g _ssh 951']
    c = (APPLIANCE / 'configurer-systeme.sh').read_text()
    assert 'useradd' not in c and 'groupadd' not in c and '= 950:950 ]' in c
    b = (APPLIANCE / 'build-appli.sh').read_text()
    assert b.index('systemd-sysusers /usr/lib/sysusers.d/00-kassette.conf') < b.index('apt-get install')        # avant les comptes des paquets


def test_repris_du_socle_declares():
    r = [x for x in (APPLIANCE / 'socle/repris').read_text().splitlines() if x and not x.startswith('#')]
    assert r == ['/etc/issue', '/etc/nftables.conf', '+/usr/lib/udev/rules.d/60-mt-st.rules', '+/etc/pam.d/samba',
                 '+/usr/lib/systemd/system-generators/mhvtl-device-conf-generator']
    c = (APPLIANCE / 'configurer-systeme.sh').read_text()
    assert {x for x in re.findall(r'> (/[A-Za-z0-9_./-]+)', c) if 'kassette' not in x} == {'/etc/issue'}
    for interdit in ('/etc/hosts', '/etc/localtime', '/etc/resolv.conf', 'machine-id', 'apt-get'):
        assert not re.search(rf'(>|rm|ln|apt).*{re.escape(interdit)}', c), interdit


def test_construction_de_l_image():
    b = (APPLIANCE / 'build-appli.sh').read_text()
    for sh, f in (('bash', 'build-appli.sh'), ('sh', 'configurer-systeme.sh'), ('bash', 'modules-mhvtl.sh')):
        assert subprocess.run([sh, '-n', str(APPLIANCE / f)]).returncode == 0
    assert re.search(r'gpg --homedir "\$SIGN"', b) and 'pip install' not in b and '.whl' not in b.replace('none-any\\.whl', '')
    assert not re.search(r'mmdebstrap --|firmware-', b)
    plat = b.replace('\\\n', ' ')
    paquets = set(re.search(r'^PAQUETS="([^"]+)"', plat, re.M)[1].split())
    assert {'smbclient', 'libnfs14', 'sshpass', 'openssh-client', 'mtx'} <= paquets
    assert not paquets & {'openssh-server', 'gcc', 'make', 'dkms', 'python3-pip', 'systemd', 'nftables'}        # compilateur : atelier seulement
    interdits = re.search(r'^RESTE=.*', b, re.M)[0]
    assert all(x in interdits for x in ('|gcc|', '|make|', '|dkms|', '|mhvtl-dkms')) and 'openssh-server' not in interdits     # SSH : apporté par le socle
    ordre = [b.index(x) for x in ('compiler-modules.sh', 'construire-couche.sh" monter', 'apt-get install', 'construire-couche.sh" modules',
                                  'chroot "$R" sh /tmp/configurer-systeme.sh', '== contrôles bloquants', 'construire-couche.sh" finir', 'signer "$OUT/kassette_$V.manifeste"')]
    assert ordre == sorted(ordre)
    assert '--ksocle "$KSOCLE"' in b and '--donnees-go' in b


def test_modules_du_noyau_signes_par_le_manifeste():
    """mhvtl.ko n'est pas signé par Debian : le verrou « integrity » du noyau le refuserait. L'image est vérifiée par dm-verity, et son
    manifeste signé nomme le noyau exact : le socle ne démarre avec elle que celui-là."""
    b = (APPLIANCE / 'build-appli.sh').read_text()
    assert "grep -q '^NOYAU=' \"$OUT/kassette_$V.manifeste\"" in b
    t = (APPLIANCE / 'socle-immuable/initramfs/socle-couches').read_text()
    assert 'echo integrity' in t and "grep -q '^NOYAU='" in t
    c = (APPLIANCE / 'configurer-systeme.sh').read_text()
    assert 'target_core_user\\ntcm_loop\\niscsi_target_mod' in c


def test_unites_remplacees_a_chaud():
    """Tout ce qui exécute du code de l'image est relancé par la voie « services », sauf ce qui couperait l'export iSCSI."""
    declares = set(app_conf()['SOCLE_SERVICES'].split())
    livrees = {p.name for p in SYSTEMD.glob('*.service') if p.is_file()}
    assert declares <= livrees and livrees - declares == {'kassette-bandotheque.service', 'kassette-echec.service'}
    assert not [u for u in declares if 'vtl' in u]
    b = (APPLIANCE / 'build-appli.sh').read_text()
    assert 'Requires=kassette-bandotheque.service' in b                      # arrêtée, elle emporterait mhvtl-fabrics
    for u in declares:
        t = (SYSTEMD / u).read_text()
        assert not re.search(r'(?m)^ExecStop', t), u
        assert not re.search(r'(?m)^(Requires|BindsTo|PartOf|Conflicts|PropagatesStopTo)=.*(vtl|target_core)', t), u


def test_voies_permises(env):  # noqa: F811
    """Jamais soft-reboot : le noyau garderait ses cibles LIO/TCMU pendant que leurs démons seraient tués."""
    v, c = env[1]._voies(), app_conf()
    assert v._liste(c['SOCLE_VOIES']) == ['services', 'kexec'] and v._unites(c) == c['SOCLE_SERVICES'].split()
    assert shlex.split(c['SOCLE_VOIE_PRETE']) == ['/usr/sbin/kassette-ctl', 'socle-voie-prete']
    plus = v._plus_a_chaud(c)
    for f in ('usr/lib/kassette/kassette/main.py', 'usr/lib/kassette-socle/kassette_socle/__init__.py', 'usr/sbin/kassette-ctl', 'usr/share/kassette/x'):
        assert v._a_chaud_permis(f, 'kassette', plus), f
    for f in ('usr/bin/vtltape', 'usr/lib/systemd/system/vtltape@.service', 'usr/lib/modules/6.12/extra/mhvtl.ko.xz', 'etc/nftables.conf',
              'etc/systemd/system/kassette.service', 'usr/lib/socle-immuable/socle.py'):
        assert not v._a_chaud_permis(f, 'kassette', plus), f


def test_appli_malade_redemarrage_kexec(banc):  # noqa: F811
    """Le contrôle d'après ne doit pas accuser la nouvelle version d'une panne d'avant."""
    banc.saine['1.0.0'] = False
    r = banc.V.decision()
    assert r['voie'] == 'kexec' and 'ne répond pas normalement' in str(r['ecartees'][0]['raison'])


def test_boucles_de_surveillance():
    """Alertes, recherche de failles et coupure automatique : sans ces boucles, leurs options s'activeraient pour rien."""
    t = (RACINE / 'kassette/api/main.py').read_text()
    t = t[t.index('async def _vie'):]
    assert 'sante.relancee(b)' in t and all(f'socle.{x}.boucle' in t for x in ('alertes', 'securite', 'coupure'))


# ============================================================================================== listes signées
def test_changement_signe_et_donnees_modifiees_refusees(ln):
    li, m = ln
    n, plein = signee().n, etat(bib(), allowed_networks=['192.0.2.0/24'])
    r = li.enregistrer({'avant': VIDE, 'listes': plein, 'motif': 'ajout', 'auteur': 'adm'})
    assert r['n'] == signee().n == n + 1 and li.listes(signee().config) == plein
    assert li.op('listes_comparer', {'listes': plein}, None)['conforme'] is True
    assert li.enregistrer({'avant': plein, 'listes': plein})['inchange'] is True
    faux = etat(bib(ini=(IQN, AUTRE)), allowed_networks=['192.0.2.0/24'])
    assert li.op('listes_comparer', {'listes': faux}, None)['conforme'] is False
    with pytest.raises(m.Refus):
        li.enregistrer({'avant': faux, 'listes': faux})
    assert signee().n == n + 1


@pytest.mark.parametrize('mauvais', [
    etat(bib(), bib(nom='lib2')), etat(bib(), bib(20)), etat({**bib(), 'id': 11}), etat({**bib(), 'id': True}), etat({**bib(), 'name': 'a\nb'}),
    etat({**bib(), 'chap_secret': 'x'}), etat({**bib(), 'initiators': [{'iqn': IQN, 'chap_password': 'x'}]}), etat({**bib(), 'initiators': [{'iqn': 'x y'}]}),
    etat({**bib(), 'demo_mode': 'oui'}), etat({**bib(), 'comment': 'a\nb'}), etat({**bib(), 'comment': 'x' * (300 << 10)}), etat(allowed_networks=['fe80::%x\n/64']),
    etat(allowed_networks=['partout']), etat(portals=['192.0.2.1;x']), etat(base_name='x'), {'iscsi': {'mot': 1}, 'libraries': []}, {'iscsi': None, 'libraries': 'x'}])
def test_entrees_refusees(ln, mauvais):
    with pytest.raises(ValueError):
        ln[0].valider(mauvais)


def test_modele_et_exemple_de_kassette_acceptes(ln):
    from kassette import configfile, listes
    cfg, sec = configfile.parse((RACINE / 'docs/exemples/kassette-config-exemple.yaml').read_text(), 'exemple-phrase-de-passe')
    d = listes.de(cfg)
    assert len(d['libraries']) == 2 and ln[0].valider(d) == d and sec.chap
    assert not any(v in json.dumps(d) for v in sec.chap.values())


def test_retour_ne_rend_pas_un_acces_retire(ln):
    li, m = ln
    ici, avant = etat(bib(ini=()), portals=['192.0.2.1']), etat(bib(ini=(AUTRE,), demo_mode=True, slots=30), bib(20, 'lib2', demo_mode=True))
    base = signee().config
    r = m.FORMAT.revenir({**base, **ici}, {**base, **avant})
    a, b = r['libraries']
    assert (a['slots'], a['initiators'], a['demo_mode']) == (30, [], False) and (b['initiators'], b['demo_mode']) == ([], False)
    assert r['iscsi'] == ici['iscsi']


def test_appliquer_dit_ce_qui_change(ln):
    li, m = ln
    r = m.FORMAT.appliquer(m.FORMAT.valider({**signee().config, **etat(bib())}))
    assert r['listes'] == ['x'] and li.base == etat(bib()) and li.ordres[-1][0] == 'listes-remettre'


def test_fichier_de_configuration_donne_au_deploiement(ln):
    """Une version, seulement si le fichier apporte quelque chose ; réseau ouvert au seul téléchargement."""
    li, m = ln
    n = signee().n
    li.configuration_initiale({})
    assert not li.ordres and signee().n == n
    li.base = etat(bib())
    li.configuration_initiale({'kassette.config': 'eA==', 'kassette.passphrase': 'phrase'})
    assert li.ordres[-1] == ('config-initiale', {'config': 'eA==', 'config_url': '', 'passphrase': 'phrase'}, False)
    assert signee().n == n + 1 and li.listes(signee().config) == li.base and 'phrase' not in json.dumps(signee().config)
    li.configuration_initiale({'kassette.config_url': 'https://exemple.lan/k.yaml'})
    assert li.ordres[-1][2] is True and signee().n == n + 1


# ============================================================================================== côté service : remettre, première mise en service
@pytest.fixture
def service(tmp_path, monkeypatch):
    from kassette.api import agent as a, store
    monkeypatch.setattr(store, 'DIR', str(tmp_path / 'service'))
    (tmp_path / 'service').mkdir()
    x = types.SimpleNamespace(ordres=[], conforme=True, store=store)
    monkeypatch.setattr(a, 'call', lambda op, timeout=300, **k: x.ordres.append((op, k)) or (x.conforme if op == 'conforme' else {}))
    return x


def test_remettre_la_version_signee(service):
    from kassette import listes
    from kassette.api import agent as a
    voulu = etat(bib(), bib(20, 'lib2', ini=()))
    r = listes.remettre(voulu)
    assert listes.de(service.store.load_config()) == voulu and len(r['ecarts']) == 3 and 'secret CHAP créé' in r['ecarts'][-1]
    secrets = service.store.load_secrets().chap
    assert list(secrets) == [f'10/{IQN}'] and secrets[f'10/{IQN}'] not in json.dumps(r)
    service.ordres.clear()
    assert listes.remettre(voulu) == {'ecarts': []} and [o for o, _ in service.ordres] == ['conforme']     # déjà en place : rien n'est touché
    service.conforme = False                                          # fichiers de mhVTL différents
    assert listes.remettre(voulu) == {'ecarts': []} and service.ordres[-1][0] == 'apply'

    def refuse(op, **k):
        if op == 'apply':
            raise a.AgentError('initiator connected')
        return False
    a.call = refuse                                                   # client connecté : rien n'est écrit
    with pytest.raises(a.AgentError):
        listes.remettre(VIDE)
    assert listes.de(service.store.load_config()) == voulu and service.store.load_secrets().chap == secrets


def test_premiere_mise_en_service(service):
    from kassette import configfile, listes
    t = (RACINE / 'docs/exemples/kassette-config-exemple.yaml').read_bytes()
    e = {'config': base64.b64encode(t).decode(), 'config_url': '', 'passphrase': 'exemple-phrase-de-passe'}
    r = listes.initiale(e)
    assert r == listes.de(service.store.load_config()) and len(r['libraries']) == 2 and service.store.load_secrets().chap and not service.ordres
    with pytest.raises(configfile.ConfigFileError):
        listes.initiale({'config': '', 'config_url': 'http://exemple.lan/k.yaml'})


# ============================================================================================== démarrage : rien d'ouvert qui ne soit signé
def limiter(d, sec, permis):
    from kassette import listes
    from kassette.agent import demarrage
    from kassette.model import Config, Secrets
    return listes.de(demarrage.limiter(listes.avec(Config(), d), Secrets(chap=sec), permis))


def test_demarrage_limite_a_la_version_signee(capsys):
    sec = {f'{i}/{x}': 'secret-exemple-1' for i in (10, 20) for x in (IQN, AUTRE)}
    sur_disque = etat(bib(ini=(IQN, AUTRE), demo_mode=True, slots=30), bib(20, 'pose', ini=(AUTRE,), demo_mode=True), allowed_networks=['0.0.0.0/0'])
    permis = etat(bib(), allowed_networks=['192.0.2.0/24'])
    r = limiter(sur_disque, sec, permis)
    a, b = r['libraries']
    assert r['iscsi'] == permis['iscsi'] and a['slots'] == 30
    assert ([i['iqn'] for i in a['initiators']], a['demo_mode']) == ([IQN], False) and (b['initiators'], b['demo_mode']) == ([], False)
    for x in limiter(sur_disque, sec, None)['libraries']:                # aucune version valable : personne
        assert (x['initiators'], x['demo_mode']) == ([], False)
    assert limiter(sur_disque, {}, permis)['libraries'][0]['initiators'] == [] and 'secret CHAP absent' in capsys.readouterr().err


@pytest.mark.parametrize('abime', [None, 'config.json', 'secrets.json'])
def test_demarrage_de_la_bandotheque(service, tmp_path, monkeypatch, capsys, abime):
    from kassette import listes
    from kassette.agent import demarrage, ops
    from kassette.model import Config, Secrets
    monkeypatch.setattr(ops, 'ETC', str(tmp_path / 'mhvtl'))
    monkeypatch.setattr(ops, 'HOME', str(tmp_path / 'cartouches'))
    monkeypatch.setattr(ops, 'run', lambda *a, **k: '')
    service.store.save_config(listes.avec(Config(), etat(bib())))
    service.store.save_secrets(Secrets(chap={f'10/{IQN}': 'secret-exemple-1', f'10/{AUTRE}': 'secret-exemple-2'}))
    if abime:
        (tmp_path / 'service' / abime).write_text('{')
    vus = []
    monkeypatch.setattr(ops, 'apply', lambda c, chap, force=False, start=True: vus.append((c['libraries'], chap, start)) or {'media_created': []})
    assert demarrage.bandotheque(etat(bib())) == 0
    if abime == 'config.json':                                         # bibliothèques gardées telles quelles, rien d'exporté
        assert not vus and IQN not in (tmp_path / 'mhvtl/fabrics.conf').read_text() and 'export iSCSI fermé' in capsys.readouterr().err
    elif abime:
        assert vus[0][0][0]['initiators'] == [] and vus[0][1:] == ({}, False)
    else:
        assert vus[0][1:] == ({f'10/{IQN}': 'secret-exemple-1'}, False)   # jamais le secret d'un initiateur non signé


# ============================================================================================== bandes pendant une mise en service
def test_bandes_retiennent_la_mise_en_service(voie, agent, capsys):  # noqa: F811
    v, m, d = voie
    assert v.crochet(['verifier', 'services']) == 0 and agent.vues[-1] == ('occupation', {'geler': False})
    for x, mot in (('bande', 'bande en cours'), ('session', 'moins de 4 heures'), ('ecriture', 'moteur des bandes')):
        agent.occupation = [x]
        capsys.readouterr()
        assert v.crochet(['verifier', 'services']) == 75 and mot in capsys.readouterr().out
    agent.occupation = []
    assert v.crochet(['avant', 'services']) == 0 and agent.vues[-1] == ('occupation', {'geler': True})     # accord seulement une fois gelé


def test_gel_seulement_quand_plus_rien_d_autre_ne_tourne(voie, agent):  # noqa: F811
    v, m, d = voie
    f = d / 'sauvegarde-1'
    f.touch()
    n = [0]

    def tour():
        n[0] += 1
        assert all(not k['geler'] for o, k in agent.vues if o == 'occupation')
        if n[0] == 3:
            f.unlink()
            v.tour = lambda: None
    v.tour = tour
    assert v.crochet(['avant', 'kexec']) == 0 and n[0] == 3 and agent.vues[-1] == ('occupation', {'geler': True})


def test_moteur_des_bandes_muet_rien_n_est_coupe(voie, agent, monkeypatch, tmp_path):  # noqa: F811
    v, m, d = voie
    from kassette_socle import bandes
    monkeypatch.setattr(bandes, 'SOCK', str(tmp_path / 'absent'))
    for x in ('services', 'kexec', 'complet'):
        assert v.crochet(['verifier', x]) != 0 and v.crochet(['avant', x]) != 0
    with pytest.raises(OSError):
        bandes.repond()


# ============================================================================================== certificat, extinction
@pytest.fixture
def mc(env, monkeypatch):  # noqa: F811
    m = env[0]
    faux, ordres = m._run, []
    monkeypatch.setattr(m, '_run', lambda cmd, timeout=60, entree=None, brut=False: subprocess.run(cmd, input=entree, text=True, capture_output=True)
                        if cmd[0] == 'openssl' else (ordres.append(cmd), faux(cmd, timeout, entree, brut))[1])
    for f in ('lchown', 'chown'):                                      # le moteur est root ; pas les essais
        monkeypatch.setattr(os, f, lambda p, u, g: None)
    monkeypatch.setattr(m, 'GID', os.getgid())
    monkeypatch.setattr(m, 'banniere', lambda *a, **k: ordres.append('bannière'))
    signer(m, {'identite': IDENTITE})
    os.makedirs(m.TLS, exist_ok=True)
    k = importlib.import_module('kassette_socle.machine')
    k.ordres = ordres
    return k, m


def paire(d, nom):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2', '-subj', f'/CN={nom}',
                    '-keyout', d / f'{nom}.k', '-out', d / f'{nom}.c'], check=True, capture_output=True)
    return {'certificat': (d / f'{nom}.c').read_text(), 'cle': (d / f'{nom}.k').read_text()}


def test_certificat_importe(mc, tmp_path):
    k, m = mc
    a, b = paire(tmp_path, 'a'), paire(tmp_path, 'b')
    assert k.op('certificat_reprendre', a, None) == {'change': True} and 'bannière' in k.ordres
    tls = Path(m.TLS)
    assert (tls / 'cert.pem').read_text() == a['certificat'] and (tls / 'key.pem').read_text() == a['cle']
    assert (tls / 'key.pem').stat().st_mode & 0o777 == 0o640
    assert k.op('certificat_reprendre', a, None) == {'change': False}
    for mauvais, e in (({**a, 'cle': b['cle']}, m.Refus), ({**a, 'cle': 'x'}, m.Refus), ({**a, 'cle': 3}, ValueError), ({}, ValueError),
                       ({**a, 'certificat': 'x' * 200_000}, ValueError)):
        with pytest.raises(e):
            k.op('certificat_reprendre', mauvais, None)
    assert (tls / 'cert.pem').read_text() == a['certificat']


def test_certificat_jamais_au_travers_d_un_lien(mc, tmp_path):
    """Dossier du certificat sur le disque de données : un lien posé machine éteinte n'est jamais suivi."""
    k, m = mc
    cible = tmp_path / 'cible'
    cible.write_text('de root')
    for n in ('cert.pem', 'key.pem'):
        (Path(m.TLS) / n).symlink_to(cible)
    a = paire(tmp_path, 'a')
    k.op('certificat_reprendre', a, None)
    assert cible.read_text() == 'de root' and not (Path(m.TLS) / 'key.pem').is_symlink() and (Path(m.TLS) / 'key.pem').read_text() == a['cle']


def test_certificat_refait_confirme_ou_ancien_garde(mc, tmp_path, monkeypatch):
    k, m = mc
    k.op('certificat_reprendre', paire(tmp_path, 'a'), None)
    avant = (Path(m.TLS) / 'cert.pem').read_text()

    def non(a, quoi):
        raise m.Refus(quoi)
    with pytest.raises(m.Refus):
        k.op('certificat_refaire', {}, non)
    with monkeypatch.context() as x:
        x.setattr(m, 'certificat', lambda noms: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            k.op('certificat_refaire', {}, lambda *a: 'adm')
    assert (Path(m.TLS) / 'cert.pem').read_text() == avant and (Path(m.TLS) / 'key.pem').exists()
    assert k.op('certificat_refaire', {}, lambda *a: 'adm') == {'change': True} and (Path(m.TLS) / 'cert.pem').read_text() != avant


def test_extinction_confirmee(mc, monkeypatch):
    k, m = mc

    def non(a, quoi):
        raise m.Refus(quoi)
    with pytest.raises(m.Refus):
        k.op('eteindre', {'forcer': True}, non)
    monkeypatch.setattr(m, 'operations_en_cours', lambda: ['sauvegarde en cours'])
    for f in ({}, {'forcer': 'oui'}):
        with pytest.raises(m.Refus, match='sauvegarde en cours'):
            k.op('eteindre', f, lambda *a: 'adm')
    assert k.op('eteindre', {'forcer': True}, lambda *a: 'adm') == {'extinction': True}
    monkeypatch.setattr(m, 'operations_en_cours', lambda: [])
    assert k.op('eteindre', {}, lambda *a: 'adm') == {'extinction': True}
    assert not [o for o in k.ordres if 'poweroff' in o]                # essais : rien n'est éteint


# ============================================================================================== format des données
def test_format_des_fichiers_decide_de_la_voie():
    """config.json et secrets.json : la version précédente refuse un champ qu'elle ne connaît pas, et le retour arrière la remettrait devant
    ces fichiers. Champ changé : retirer « services » de SOCLE_VOIES pour cette version (docs/systeme-immuable.md), puis remettre la
    liste à jour."""
    from kassette.model import Config, Secrets

    def champs(s, d, n=''):
        s = d.get(s['$ref'].rsplit('/', 1)[1], s) if '$ref' in s else s
        out = {n} if n else set()
        for k, v in (s.get('properties') or {}).items():
            out |= champs(v, d, f'{n}.{k}'.strip('.'))
        for x in [*([s['items']] if 'items' in s else []), *(s.get('anyOf') or [])]:
            out |= champs(x, d, n)
        return out
    vu = {n: sorted(champs(c.model_json_schema(), c.model_json_schema().get('$defs', {}))) for n, c in (('config.json', Config), ('secrets.json', Secrets))}
    f = APPLIANCE / 'tests/donnees/format-fichiers.json'
    assert json.loads(f.read_text()) == vu, f'format des fichiers changé : {json.dumps(vu)}'
    with pytest.raises(ValueError):
        Config.model_validate({**Config().model_dump(mode='json'), 'ajoute_apres': 1})
