# SPDX-License-Identifier: AGPL-3.0-or-later
"""Essais communs de ksocle (commun/, copie figée) appliqués à kassette."""
import json
import shutil
import socketserver
import sys
import tempfile
import threading
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).parent / 'commun'))
sys.path.insert(1, str(RACINE / 'kassette' / '_vendor'))

# chaque essai écarté : ce que kassette fait autrement → l'essai propre qui le contrôle
SANS_OBJET = {
    'test_uid_fixe_identique_partout': 'fichier 00-kassette.conf, groupe _ssh fixé aussi → test_comptes_a_identifiants_fixes',
    'test_repris_du_socle': 'règles udev et générateur des paquets de bande → test_repris_du_socle_declares',
    'test_script_de_construction': 'modules de mhVTL construits dans un atelier → test_construction_de_l_image',
    'test_s2_07_noyau_verrouille': 'image à modules noyau → test_modules_du_noyau_signes_par_le_manifeste',
    'test_services_toutes_les_unites_qui_executent_l_appli': 'kassette-bandotheque laissée en marche → test_unites_remplacees_a_chaud',
    'test_coupure_surveillee_par_l_appli': 'boucles lancées par ksocle.admin → test_boucles_de_surveillance',
    'test_taches_de_fond_du_service': 'boucles lancées par ksocle.admin → test_boucles_de_surveillance',
    'test_declaration_comprise_par_le_socle': 'voie soft-reboot jamais permise → test_voies_permises',
    'test_appli_deja_malade_pas_de_voie_services': 'voie soft-reboot jamais permise → test_appli_malade_redemarrage_kexec',
}


def pytest_collection_modifyitems(items):
    for i in items:
        if i.path.parent.name == 'commun' and i.originalname in SANS_OBJET:
            i.add_marker(pytest.mark.skip(reason=SANS_OBJET[i.originalname]))


class Agent:
    """Moteur des bandes de remplacement, sur une vraie prise ; `occupation` : sa réponse, `vues` : demandes reçues."""

    def __init__(self, prise):
        self.occupation, self.vues = [], []
        moi = self

        class Reponse(socketserver.StreamRequestHandler):
            def handle(self):
                d = json.loads(self.rfile.readline())
                moi.vues.append((d['op'], d['args']))
                r = {'ok': True, 'result': moi.occupation if d['op'] == 'occupation' else True}
                self.wfile.write(json.dumps(r).encode() + b'\n')
        self.srv = socketserver.ThreadingUnixStreamServer(prise, Reponse)
        threading.Thread(target=self.srv.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True).start()


@pytest.fixture(autouse=True)
def _unites_en_marche(request, monkeypatch):
    """repond() contrôle aussi kassette-agent.service : en marche, cet essai commun ne simule que la route du service."""
    if request.node.name == 'test_repond_lit_la_vraie_route':
        monkeypatch.setattr(request.getfixturevalue('env')[0], '_etat_service', lambda u: 'active')


@pytest.fixture(autouse=True)
def agent(monkeypatch):
    """kassette-agent remplacé (rien en cours) ; modules de kassette_socle relus avec le moteur de chaque essai."""
    for x in [x for x in sys.modules if x.startswith('kassette_socle.')]:
        del sys.modules[x]
        paquet, nom = sys.modules['kassette_socle'], x.rsplit('.', 1)[1]
        if hasattr(paquet, nom):
            delattr(paquet, nom)
    d = tempfile.mkdtemp(prefix='ka-')            # chemin court : 107 octets au plus pour une prise
    monkeypatch.setenv('KASSETTE_AGENT_SOCK', f'{d}/a.sock')
    a = Agent(f'{d}/a.sock')
    yield a
    a.srv.shutdown()
    a.srv.server_close()
    shutil.rmtree(d)
