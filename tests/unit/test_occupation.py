# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mise en service d'une mise à jour : qui se sert des bandes (kassette/iscsi.py), export gelé seulement quand plus rien ne bouge et
toujours rétabli (kassette/agent/occupation.py). Rien n'est gelé sur la machine d'essai."""
import io
import json
import os
import shutil
import subprocess
import time
import types
from pathlib import Path

import pytest

from kassette import iscsi
from kassette.agent import occupation as o, ops, server

SERIE = 'KSTBIB01'


class Bandes:
    """Cibles LIO, cartouches et robot d'essai ; nft : la table posée, comme le noyau la garderait."""

    def __init__(self, tmp, mp):
        self.table, self.gels = False, 0
        self.cibles, self.cartouches = tmp / 'lio', tmp / 'cartouches'
        self.compteurs = self.cibles / 'iqn.2026-12.lab.exemple:a/tpgt_1/lun/lun_0/statistics/scsi_tgt_port'
        self.compteurs.mkdir(parents=True)
        self.lu(0)
        self.bande = self.cartouches / '10' / 'KST001L8'
        self.bande.mkdir(parents=True)
        (self.bande / 'data.0').write_bytes(b'x')
        self.inventaire = {'drives': [{'n': 0, 'full': True, 'barcode': 'KST001L8'}], 'slots': [], 'map': []}
        self.sessions = 0
        mp.setattr(iscsi, 'CIBLES', str(self.cibles))
        mp.setattr(iscsi, '_bibliotheques', lambda: [(10, SERIE)])
        mp.setattr(iscsi, '_nft', self._nft)
        mp.setattr(iscsi, 'sessions_iscsi', lambda: self.sessions)
        mp.setattr(ops, 'HOME', str(self.cartouches))
        mp.setattr(ops, 'ETC', str(tmp / 'mhvtl'))
        mp.setattr(ops, '_library_status', lambda lid, serie: {'inventory': self.inventaire})

    def lu(self, mio):
        for n in ('read_mbytes', 'write_mbytes'):
            (self.compteurs / n).write_text(f'{mio if n[0] == "r" else 0}\n')

    def ecrire(self):
        with open(self.bande / 'data.0', 'ab') as f:
            f.write(b'bloc')

    def _nft(self, args, entree=None):
        rc = 0
        if args == ['-f', '-']:
            self.table, self.gels = True, self.gels + 1
        elif args[0] in ('list', 'delete'):
            rc = 0 if self.table else 1
            self.table = self.table and args[0] != 'delete'
        return subprocess.CompletedProcess(args, rc, '', '')


@pytest.fixture
def ici(tmp_path, monkeypatch):
    """Bandes d'essai ; l'horloge avance des attentes demandées, sans dormir."""
    monkeypatch.setenv('KASSETTE_RUN', str(tmp_path / 'run'))
    t = [100000.0]
    x = types.SimpleNamespace(t=t, b=Bandes(tmp_path, monkeypatch), tour=lambda: None, pause=tmp_path / 'pause.json')
    monkeypatch.setattr(iscsi, '_horloge', lambda: t[0])
    monkeypatch.setattr(o, 'PAUSE', str(x.pause))
    monkeypatch.setattr(o, '_gele', False)
    monkeypatch.setattr(o, 'time', types.SimpleNamespace(monotonic=time.monotonic, sleep=lambda s: (t.__setitem__(0, t[0] + s), x.tour())))
    x.pauser = lambda duree=600: x.pause.write_text(json.dumps({'voie': 'kexec', 'fin': t[0] + duree}))
    return x


def calme(ici, heures=5):
    """Session ouverte, connue du moteur, dont plus personne ne se sert depuis `heures`."""
    ici.b.sessions = 1
    iscsi.releve()
    ici.t[0] += heures * 3600


def test_bande_qui_sert_ou_session_recente(ici):
    ici.b.sessions = 1
    for age, attendu in ((0, ['bande']), (3600, ['session']), (3 * 3600 + 60, [])):
        ici.t[0] += age
        assert o.occupation() == attendu
    # écriture (même petite), cartouche déplacée, lecture d'une restauration : le délai repart
    for geste in (ici.b.ecrire, lambda: ici.b.inventaire.update(slots=[{'n': 1, 'barcode': 'KST002L8'}]), lambda: ici.b.lu(200)):
        geste()
        ici.t[0] += o.FRAIS + 1
        assert o.occupation() == ['bande']
        ici.t[0] += iscsi.CALME + 1
        assert o.occupation() == []
    ici.b.sessions = 0                                       # plus de session : rien à attendre, la mémoire est effacée
    assert iscsi.releve() == {'sessions': 0, 'calme': None} and not os.path.exists(os.path.join(iscsi._run_dir(), 'iscsi.json'))
    assert not ici.b.gels


def test_surveillance_des_lecteurs_n_est_pas_une_lecture(ici):
    """Client qui interroge ses lecteurs pendant des mois sans rien écrire : quelques Mio par 5 minutes."""
    ici.b.sessions = 1
    iscsi.releve()
    for n in range(1, 60):
        ici.t[0] += 300
        ici.b.lu(n * 3)
        iscsi.releve()
    assert o.occupation() == []
    for k in range(3):                                       # restauration lente vue par des relevés rapprochés : comptée en tout
        ici.t[0] += 60
        ici.b.lu(180 + (k + 1) * 6)
        r = iscsi.releve()
    assert r['calme'] == 0


def test_activite_illisible_tenue_pour_une_ecriture(ici, capsys):
    calme(ici)
    assert o.occupation() == []
    shutil.rmtree(ici.b.compteurs)
    for _ in range(2):                                       # jamais devenue « calme » sans avoir été mesurée
        ici.t[0] += 10 * 3600
        assert o.occupation(geler=True) == ['bande'] and not ici.b.table
    assert 'illisible' in capsys.readouterr().out


def test_sessions_illisibles_tenues_pour_actives(ici, monkeypatch):
    calme(ici, 10)

    def illisible():
        raise OSError(5, 'E/S')
    monkeypatch.setattr(iscsi, 'sessions_iscsi', illisible)
    for frais in (False, True):
        assert iscsi.releve(frais) == {'sessions': 1, 'calme': 0.0}
    assert o.occupation(geler=True) == ['bande']


def test_gel_accorde(ici):
    calme(ici)
    ici.pauser()
    assert o.occupation(geler=True) == [] and ici.b.table and o.gele()
    assert o.occupation(geler=True) == [] and ici.b.gels == 1        # redemandé : déjà accordé
    o.tour()
    assert ici.b.table                                       # pause encore posée : rien n'est levé


def test_ecriture_commencee_pendant_la_bascule(ici):
    """Session muette depuis des heures ; le client écrit entre le contrôle et le gel : tout est relâché, rien n'est coupé."""
    calme(ici)
    ici.pauser()
    ici.tour, t0 = ici.b.ecrire, ici.t[0]
    assert o.occupation(geler=True) == ['bande']
    assert ici.b.gels == 1 and not ici.b.table and not o.gele()
    assert ici.t[0] - t0 <= 5                                # paquets retenus quelques secondes : TCP les renvoie
    ici.tour = lambda: None
    ici.t[0] += iscsi.CALME + 1
    assert o.occupation(geler=True) == [] and ici.b.table


def test_nouvelle_session_apparue_au_dernier_moment(ici):
    ici.tour = lambda: setattr(ici.b, 'sessions', 1)
    assert o.occupation(geler=True) == ['bande'] and not ici.b.table and not o.gele()


def test_ordre_du_moteur_en_cours(ici):
    with ops.LOCK:
        assert o.occupation() == o.occupation(geler=True) == ['ecriture']
    assert not ici.b.gels and o.occupation() == []


@pytest.mark.parametrize('cas', ['levée', 'expirée', 'illisible', 'moteur relancé', 'autre question'])
def test_export_toujours_retabli(ici, monkeypatch, cas):
    ici.pauser()
    assert o.occupation(geler=True) == [] and ici.b.table
    if cas == 'expirée':
        ici.t[0] += 601
    elif cas == 'illisible':
        ici.pause.write_text('{')
    elif cas != 'autre question':
        ici.pause.unlink()
    if cas == 'moteur relancé':
        monkeypatch.setattr(o, '_gele', False)
        monkeypatch.setattr(o.threading, 'Thread', lambda **k: types.SimpleNamespace(start=lambda: None))
        o.demarrer()
        assert o.gele()
    if cas == 'autre question':
        assert o.occupation() == []                          # page ouverte après une bascule abandonnée
    else:
        o.tour()
    assert not ici.b.table and not o.gele()


def test_nft_en_panne(ici, monkeypatch):
    """Gel impossible : refusé, rien ne reste gelé. Rétablissement impossible : repris au tour suivant."""
    bon = iscsi._nft
    monkeypatch.setattr(iscsi, '_nft', lambda a, e=None: subprocess.CompletedProcess(a, 1, '', 'busy'))
    with pytest.raises(RuntimeError, match='busy'):
        o.occupation(geler=True)
    assert not o.gele()
    monkeypatch.setattr(iscsi, '_nft', bon)
    assert o.occupation(geler=True) == []
    monkeypatch.setattr(iscsi, '_nft', lambda a, e=None: subprocess.CompletedProcess(a, 0 if a[0] == 'list' else 1, '', 'busy'))
    with pytest.raises(RuntimeError):
        o.tour()
    assert o.gele() and ici.b.table
    monkeypatch.setattr(iscsi, '_nft', bon)
    o.tour()
    assert not ici.b.table and not o.gele()


def test_plus_rien_ne_s_ecrit_pendant_le_gel(ici, monkeypatch):
    """Par la socket : ce qui écrit est refusé, les lectures non ; gel levé, tout repart."""
    monkeypatch.setattr(server.struct, 'unpack', lambda *a: (1, 0, 0))
    monkeypatch.setitem(ops.OPS, 'map', lambda **k: 'fait')
    monkeypatch.setitem(ops.OPS, 'status', lambda **k: 'lu')

    def demander(op):
        h = types.SimpleNamespace(request=types.SimpleNamespace(getsockopt=lambda *a: b''), rfile=io.BytesIO(json.dumps({'op': op}).encode() + b'\n'),
                                  wfile=io.BytesIO())
        server.Handler.handle(h)
        return json.loads(h.wfile.getvalue())
    ici.pauser()
    assert o.occupation(geler=True) == []
    assert demander('map') == {'ok': False, 'error': o.REFUS} and demander('status')['ok']
    ici.pause.unlink()
    o.tour()
    assert demander('map') == {'ok': True, 'result': 'fait'}


def test_ports_et_regles(ici, tmp_path):
    (tmp_path / 'mhvtl').mkdir()
    (tmp_path / 'mhvtl' / 'fabrics.conf').write_text('Fabric: iscsi\n Portal: 0.0.0.0:3260\n Portal: 192.0.2.5:3270\n Portal: [2001:db8::1]:3280\n'
                                                     ' Portal: 192.0.2.5:99999\n')
    assert iscsi.ports() == [3260, 3270, 3280]
    gel = iscsi.regles()
    assert 'ct state new reject with tcp reset' in gel and 'dport @ports drop' in gel
    assert '443' not in gel and gel.count(f'timeout {iscsi.REFUS_MAX}s') == 3     # le noyau lève seul chaque port
    voie = (Path(iscsi.__file__).parent / '_vendor/ksocle/appliance/voie.py').read_text()
    assert f'PAUSE_MAX = {iscsi.REFUS_MAX} ' in voie
    nft = shutil.which('nft') or '/usr/sbin/nft'
    if os.path.exists(nft) and subprocess.run(['unshare', '-rn', 'true'], capture_output=True, timeout=20).returncode == 0:
        r = subprocess.run(['unshare', '-rn', 'sh', '-c', f'{nft} -f - && {nft} delete table inet {iscsi.TABLE}'], input=gel, capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr


def test_releve_lent_ne_bloque_personne(ici, monkeypatch):
    """Un relevé attend une bibliothèque muette : la page répond quand même."""
    import fcntl
    calme(ici, 1)
    fd = os.open(os.path.join(iscsi._run_dir(), 'iscsi.verrou'), os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        assert iscsi.releve(frais=False) == {'sessions': 1, 'calme': 3600.0}
        monkeypatch.setattr(iscsi, 'VERROU_MAX', 0)
        with pytest.raises(TimeoutError):
            iscsi.releve()
        with pytest.raises(TimeoutError):                    # le moteur commun le tient pour occupé
            o.occupation(geler=True)
        assert not ici.b.table and not o.gele()
    finally:
        os.close(fd)


def test_comptage_des_sessions(tmp_path, monkeypatch):
    monkeypatch.setattr(iscsi, 'CIBLES', str(tmp_path / 'lio'))
    assert iscsi.sessions_iscsi() == 0                       # LIO absent
    t = tmp_path / 'lio' / 'iqn.a' / 'tpgt_1'
    (t / 'acls' / 'iqn.client').mkdir(parents=True)
    (t / 'acls' / 'iqn.client' / 'info').write_text('InitiatorName: iqn.client\n')
    (t / 'dynamic_sessions').write_text('iqn.demo\n')
    assert iscsi.sessions_iscsi() == 2
    vrai = os.listdir

    def listdir(p):
        if str(p).endswith('acls'):
            raise PermissionError(p)
        return vrai(p)
    monkeypatch.setattr(iscsi.os, 'listdir', listdir)
    with pytest.raises(OSError):
        iscsi.sessions_iscsi()
