# SPDX-License-Identifier: AGPL-3.0-or-later
"""Administration de kassette sur le socle commun (ksocle.admin) : comptes locaux et double authentification, jetons d'API,
OIDC et Active Directory, sessions, journal d'audit, alertes, syslog, page Sécurité, coupure automatique, assistants.

Ses tables (socle_*) sont dans <données>/kassette.sqlite, ses secrets dans <données>/secrets. Ce module le branche sur kassette : rôles des
routes, problèmes signalés, rapport, paquet de support, accès repris d'une sauvegarde."""
from __future__ import annotations

import contextlib
import json
import os
import socket
import sqlite3
import time
from pathlib import Path

from fastapi import HTTPException
from ksocle.admin import Appli, Socle
from ksocle.admin.scelles import assainir_au_demarrage
from ksocle.appliance.page import Moteur
from ksocle.assistant import Assistant

from . import __version__
from .api import agent, store

BASE = 'kassette.sqlite'
PAGES = ('access', 'setup', 'security', 'alerts', 'logs', 'audit', 'about', 'ports')
DEMARRAGE = 'demarrage.json'
SECRETS = ('oidc-client-secret', 'ad-liaison', 'smtp-password', 'oauth-refresh-token')       # dans <données>/secrets, portés par une sauvegarde
TITRES = {'kassette': ('{fr}', '{en}')}
ECRITURE = ('POST', 'PUT', 'PATCH', 'DELETE')


def appli() -> Appli:
    d = Path(store.DIR)
    ap = Appli.depuis_env('kassette', __version__, base=d / BASE)
    ap.donnees, ap.pages, ap.depot_maj = d, PAGES, ''        # mise à jour par image : page Système immuable
    ap.hote = ap.hote or socket.gethostname()
    ap.etapes_installation = ('sauvegarde',)
    ap.alias_1x = False
    ap.confirmer_acces = True                                # identité redemandée pour ouvrir un accès
    ap.reglages_scelles = ('alertes', 'syslog')
    return ap


def machine_redemarree() -> bool:
    """Première ouverture depuis le démarrage de la machine (identifiant tiré par le noyau à chaque démarrage). Une relance du service
    seul garde le code d'enrôlement affiché."""
    if not os.environ.get('KASSETTE_SCEAU_SOCK'):
        return False
    with open('/proc/sys/kernel/random/boot_id') as f:
        n = f.read().strip()
    neuf = store.read_json(DEMARRAGE) != n
    if neuf:
        store.write_json(DEMARRAGE, n)
    return neuf


class Administration(Socle):
    """Socle commun branché sur les données de kassette (store.DIR)."""

    def __init__(self):
        self._renouveler = machine_redemarree()
        assainir_au_demarrage('kassette', Path(store.DIR) / BASE)
        super().__init__(appli(), TITRES)
        store.brancher(self.audit)
        self.moteur = Moteur(os.environ.get('KASSETTE_SOCLE_SOCK', ''))
        self.alertes.verifier, self.alertes.rapport_texte = self.problemes, self.rapport
        self.journaux.paquet_supplement = self.paquet
        self.regles += [(None, '/api/v1/libraries', 'reader')]          # le rôle exact est contrôlé par chaque route
        self.publiques |= {'/api/v1/health', '/api/v1/openapi.json',
                           # assistant du premier démarrage : ces routes contrôlent elles-mêmes la session d'enrôlement
                           '/api/v1/setup/appbackup', '/api/v1/setup/appbackup/test',
                           *(f'/api/v1/setup/restore/{x}' for x in ('upload', 'destination', 'preview', 'apply'))}
        # routes ouvertes à un jeton d'API ; celles qui changent un accès lui demandent une preuve d'identité (session.reauth),
        # qu'il ne peut pas donner
        self.jetons_permis += [(None, '/api/v1/appbackup', False), (None, '/api/v1/config', False)]
        self.humains += [(ECRITURE, '/api/v1/system', False), (ECRITURE, '/api/v1/immuable', False)]

        def sauvegarde_reglee() -> bool:
            from .api import appbackup_svc
            return bool(appbackup_svc.settings()['actif'])
        self.etapes_assistant(Assistant.communes(
            'acces', 'oidc', 'sauvegarde', 'alertes', 'syslog', 'maj',
            routes={'acces': '#/access', 'oidc': '#/access?onglet=oidc', 'sauvegarde': '#/appbackup', 'alertes': '#/alerts',
                    'syslog': '#/logs', 'maj': '#/immuable'},
            verifier={'oidc': lambda: bool(self.acces.methodes()['oidc']), 'sauvegarde': sauvegarde_reglee,
                      'alertes': lambda: bool(self.alertes.cfg().get('actif')),
                      'syslog': lambda: bool(self.journaux.cfg().get('enabled')),
                      'maj': lambda: bool((self.securite.socle() or {}).get('publiee') if self.securite.socle else None)}))
        if self.garde is None:
            self.acces.initialiser()
            self._renouveler_code()
        else:
            suite = self.garde.apres

            def apres():
                if suite is not None:
                    suite()
                self._renouveler_code()
            self.garde.apres = apres
            if self.garde.etat == 'prete':
                self._renouveler_code()
                self.garde.valider(abandonner=False)

    def fermer(self) -> None:
        store.brancher(None)
        self.stock.fermer()

    def _renouveler_code(self) -> None:
        """Code d'enrôlement changé à chaque démarrage de la machine tant qu'aucun administrateur n'existe : celui du disque de
        données a pu être lu machine éteinte."""
        if self._renouveler and self.acces.besoin_enrolement():
            self.acces.code_enrolement(nouveau=True)
        self._renouveler = False

    def apres_restauration(self, base: str) -> str | None:
        """Accès d'une sauvegarde .kbak remis dans la base en service. `base` : ses tables du socle, lues ligne à ligne dans leurs
        colonnes connues, jamais le schéma du fichier. Sessions fermées, accès scellés. Rend l'erreur si la machine n'a pas pu en
        garder la copie : ceux d'avant sont alors remis au démarrage."""
        generation = self.acces.generation()
        ordres = [(f'DELETE FROM {t}', ()) for t in TABLES]
        for t, (colonnes, lignes) in lire_base(base).items():
            q = f"INSERT INTO {t} ({', '.join(colonnes)}) VALUES ({', '.join('?' * len(colonnes))})"
            ordres += [(q, x) for x in lignes]
        self.stock.transaction(ordres)
        if self.acces.generation() < generation:         # aucune session d'avant la restauration ne redevient valable
            self.stock.poser('session_gen', generation)
        self.acces.fermer_sessions()
        with self.acces._verrou:
            self.acces._setup.clear()                    # session d'enrôlement de l'assistant comprise
        self.acces._meta.clear()
        self.alertes._jeton = None
        if self.acces.besoin_enrolement():
            self.acces.code_enrolement()
        else:
            self.acces.effacer_secret('enroll-code')
        self.journaux.syslog.configurer(self.journaux.cfg())
        if self.garde is None:
            return None
        try:
            self.garde.adopter()
            return None
        except Exception as e:  # noqa: BLE001 - rapporté à l'administrateur
            with contextlib.suppress(Exception):
                self.garde.alerter('acces-restauration', 'danger', f'ceux d\'avant la restauration sont gardés ({e}).',
                                   f'those from before the restore are kept ({e}).')
            return str(e)[:300]

    # ------------------------------------------------------------------------------------------ branchements
    def alertes_systeme(self) -> dict:
        """Alertes du système immuable, gardées par root ; {} hors appliance ou si le moteur ne répond pas."""
        if not self.moteur.actif():
            return {}
        try:
            return self.moteur.appeler('alertes') or {}
        except HTTPException:
            return {}

    def problemes(self) -> list[dict]:
        from .api import etat
        return [{'cle': p['id'], 'niveau': {'warning': 'warn'}.get(p['level'], p['level']), 'code': 'kassette',
                 'params': {'fr': p['fr'], 'en': p['en']}} for p in etat.problemes(self)]

    def rapport(self, langue: str) -> tuple[str, str]:
        n, en = socket.gethostname(), langue == 'en'
        pbs, cfg = self.alertes.problemes(), store.load_config()
        titre = f'[kassette {n}] ' + ('Report ' if en else 'Rapport ') + time.strftime('%Y-%m-%d')
        lignes = [f'kassette {__version__} - {n}', f'{"Libraries" if en else "Bibliothèques"} : {len(cfg.libraries)}',
                  f'{"Current problems" if en else "Problèmes en cours"} : {len(pbs)}']
        return titre, '\n'.join(lignes + [f'- {p["titre_en" if en else "titre_fr"]}' for p in pbs[:50]]) + '\n'

    def paquet(self) -> dict[str, str]:
        """Paquet de support : état et journal des bandes, configuration sans secret."""
        def j(v):
            return json.dumps(v, indent=1, ensure_ascii=False)
        f = {'config.json': j(store.load_config().model_dump(mode='json', exclude_none=True)), 'alertes.json': j(self.alertes_systeme())}
        for nom, op, kw in (('journal.json', 'journal', {'lines': 5000, 'hide_self': False}), ('system.json', 'system_info', {}),
                            ('status.json', 'status', {})):
            try:
                f[nom] = j(agent.call(op, timeout=120, **kw))
            except agent.AgentError as e:
                f[nom] = j({'error': str(e)})
        return f


TABLES = {'socle_reglages': 'cle valeur', 'socle_revisions': 'id ts auteur resume avant apres etat',
          'socle_comptes': 'utilisateur hash role totp_secret totp_etat cree derniere origine',
          'socle_jetons': 'id nom role empreinte cree cree_par expire dernier',
          'socle_audit': 'id ts acteur methode action objet detail resultat adresse prec empreinte',
          'socle_problemes': 'cle niveau code params depuis vu envoye acquitte'}


def lire_base(chemin: str) -> dict[str, tuple[list[str], list[tuple]]]:
    """Tables du socle d'une base sauvegardée, ouverte en lecture seule. ValueError : base abîmée."""
    out = {}
    try:
        with contextlib.closing(sqlite3.connect(f'{Path(chemin).resolve().as_uri()}?mode=ro&immutable=1', uri=True)) as c:
            tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for t, colonnes in TABLES.items():
                if t in tables:
                    la = {r[1] for r in c.execute(f'PRAGMA table_info({t})')}
                    cols = [x for x in colonnes.split() if x in la]
                    out[t] = (cols, [tuple(x) for x in c.execute(f"SELECT {', '.join(cols)} FROM {t}")])
    except sqlite3.Error as e:
        raise ValueError(f'unreadable account database: {type(e).__name__}') from None
    if 'socle_comptes' not in out or 'socle_reglages' not in out:
        raise ValueError('unreadable account database: tables missing')
    return out
