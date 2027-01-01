# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sauvegarde de l'application kassette (norme commune docs/norme-sauvegarde-applis.md, module kassette.appbackup).

Le fichier de sauvegarde (.kbak) n'est pas le fichier de configuration (kassette-config) : la configuration décrit une bandothèque, la
sauvegarde remet l'appliance dans son état.

Contenu du fichier (sous data/) :
  api/kassette.sqlite         administration commune : comptes, jetons, OIDC, Active Directory, alertes, syslog, page Sécurité, journal
                          d'audit ; api/secrets/ : ses secrets ;
  api/config.json         export iSCSI et bibliothèques, emplacements des cartouches recalés sur l'inventaire réel ;
  api/secrets.json        secrets CHAP ;
  api/appbackup*.json     réglages de la sauvegarde planifiée, leurs secrets et son état ;
  api/tls/                certificat HTTPS et sa clé ;
  mhvtl/…                 fichiers de mhVTL (copie de contrôle, régénérés à la restauration) ;
  cartridges/<id>/<code>/… données des cartouches, seulement avec l'option « inclure les données des cartouches ».
Exclus : images de mise à jour déposées, fichiers .kbak locaux, code de premier accès, clé de signature des sessions ; nom, réseau et heure
(configuration signée, copiée à part par l'appliance).

Mot de passe de la destination et phrase de passe planifiée : appbackup-secrets.json (0600), jamais renvoyés par l'API ; le mot de passe
n'est présenté qu'à la destination pour laquelle il a été saisi."""
from __future__ import annotations

import datetime as _dt
import errno
import json
import logging
import os
import shutil
import socket
import threading
import time

from fastapi import HTTPException
from ksocle.admin.messages import Refus
from ksocle.admin.sauvegarde import copier_sqlite

from .. import __version__, administration, appbackup as ab, travaux
from ..model import Config, Secrets
from . import agent, etat, session as auth, store

log = logging.getLogger('kassette.sauvegarde')
APPLI = 'kassette'
FICHIERS = ('secrets.json', 'appbackup.json', 'appbackup-secrets.json', 'appbackup-state.json')
TLS = ('cert.pem', 'key.pem')
BASE = administration.BASE
SECRETS_SOCLE = tuple(f'secrets/{n}' for n in administration.SECRETS)
OPTION_CARTOUCHES = 'cartouches'
RUN_LOCK = threading.Lock()


def local_dir() -> str:
    d = os.path.join(store.DIR, 'appbackup')
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def hostname() -> str:
    return socket.gethostname().split('.')[0] or 'kassette'


# ---------------------------------------------------------------- réglages et secrets

def settings(strict: bool = False) -> dict:
    """Réglages ; fichier abîmé : ceux par défaut, ou OSError avec `strict`."""
    r = store.read_json('appbackup.json')
    if not r:
        if strict and os.path.exists(store._path('appbackup.json')):
            raise OSError(errno.EINVAL, 'JSON', store._path('appbackup.json'))
        return ab.reglages_defaut()
    try:
        return ab.valider_reglages(r)
    except ab.ErreurSauvegarde:
        return ab.reglages_defaut()


def secrets() -> dict:
    return store.read_json('appbackup-secrets.json', {}) or {}


def sort_les_secrets(body: dict) -> bool:
    """Réglages qui changent qui peut ouvrir les sauvegardes (phrase) ou où elles partent (destination, son mot de passe)."""
    return body.get('passphrase') is not None or body.get('password') is not None \
        or ab.valider_reglages(body)['destination'] != ab.valider_reglages(settings())['destination']


def reduit(body: dict) -> bool:
    """Réglages qui font perdre des sauvegardes sans bruit : planification coupée, moins de copies gardées."""
    r, place = ab.valider_reglages(body), settings()
    return place['actif'] and not r['actif'] or r['retention'] < place['retention']


def save_settings(body: dict) -> dict:
    """body : réglages (valider_reglages) + password / passphrase (None : inchangé ; '' : effacé)."""
    r = ab.valider_reglages(body)
    sec = secrets()
    if not meme_destination(r['destination']):
        if body.get('password') is None and sec.get('destination_password') and r['destination'].get('hote') \
                and r['destination']['type'] in AVEC_MDP:
            raise ab.ErreurSauvegarde('destination_mdp')
        sec.pop('destination_password', None)
    for champ, cle in (('password', 'destination_password'), ('passphrase', 'passphrase')):
        v = body.get(champ)
        if v is None:
            continue
        if v == '':
            sec.pop(cle, None)
        else:
            if champ == 'passphrase':
                ab.verifier_phrase(v)
            elif len(v) > 500:
                raise ab.ErreurSauvegarde('champ', champ='password')
            sec[cle] = v
    if r['actif'] and not sec.get('passphrase'):
        raise auth.kerr(422, 'sauvegarde.phrase_absente')
    store.write_json('appbackup-secrets.json', sec)
    store.write_json('appbackup.json', r, 0o640)
    # prochaine échéance comptée à partir de maintenant (pas de lancement immédiat après une modification)
    st = run_state()
    st['last_attempt'] = int(time.time())
    store.write_json('appbackup-state.json', st, 0o640)
    return r


def public_settings() -> dict:
    sec = secrets()
    return dict(settings(), password_set=bool(sec.get('destination_password')),
                passphrase_set=bool(sec.get('passphrase')))


AVEC_MDP = ('smb', 'sftp')


def meme_destination(d: dict) -> bool:
    """`d` est la destination enregistrée : même protocole, même serveur, même port, même compte. Sinon le mot de passe
    enregistré partirait ailleurs : à ressaisir."""
    place = settings()['destination']
    if not d.get('hote') or not place.get('hote'):
        return False
    d = ab.valider_destination(d)
    return not ab.mot_de_passe_ailleurs(place, d) and \
        all(d.get(k) == place.get(k) for k in ('type', 'hote', 'port', 'utilisateur', 'domaine'))


def destination(r: dict | None = None, password: str | None = None) -> ab.Destination:
    r = r or settings()
    pw = password
    if pw is None:
        pw = secrets().get('destination_password', '')
        if pw and not meme_destination(r['destination']):
            if r['destination'].get('type') in AVEC_MDP:
                raise ab.ErreurSauvegarde('destination_mdp')
            pw = ''
    return ab.Destination(r['destination'], pw, dossier_etat=store.DIR)


def run_state() -> dict:
    return store.read_json('appbackup-state.json', {}) or {}


def summary() -> dict:
    """Tableau de bord : dernière réussite, dernier échec, prochaine échéance (sans secret)."""
    r, st = settings(), run_state()
    nxt = ab.prochaine_echeance(r, _dt.datetime.now().astimezone())
    return {'enabled': r['actif'], 'next': int(nxt.timestamp()) if nxt else None,
            'destination': destination(r).decrire() if r['destination'].get('hote') else None,
            'last': st.get('last'), 'last_ok': st.get('last_ok'), 'last_error': st.get('last_error'),
            'running': bool(st.get('running')) and RUN_LOCK.locked()}


# ---------------------------------------------------------------- préparation (collecte de l'état)

def _copier(src: str, dst: str):
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(src, dst)
    os.chmod(dst, 0o600)


def preparer(dossier: str, cartouches: bool) -> dict:
    """Range tout l'état sous `dossier` (données de la sauvegarde) ; rend l'extra du fichier."""
    from .main import sync_positions
    api = os.path.join(dossier, 'api')
    os.makedirs(os.path.join(api, 'tls'))
    with store.LOCK:
        cfg = store.load_config()
        try:
            cfg = sync_positions(cfg)           # emplacements réels des cartouches (porte, lecteurs, rangées)
        except Exception:                       # moteur arrêté : configuration enregistrée telle quelle
            pass
        d = cfg.model_dump(mode='json', exclude_none=True)
        d.pop('secrets', None)
        with open(os.path.join(api, 'config.json'), 'w', encoding='utf-8') as f:
            json.dump(d, f, indent=1, ensure_ascii=False)
        copier_sqlite(os.path.join(store.DIR, BASE), os.path.join(api, BASE))
        os.chmod(os.path.join(api, BASE), 0o600)
        for n in FICHIERS + SECRETS_SOCLE:
            p = os.path.join(store.DIR, n)
            if os.path.isfile(p):
                _copier(p, os.path.join(api, n))
    for n in TLS:
        if os.path.isfile(os.path.join(etat.TLS, n)):
            _copier(os.path.join(etat.TLS, n), os.path.join(api, 'tls', n))
    rep = agent.call('appbackup_export', dossier=dossier, cartridges=cartouches,
                     libraries=[lib.id for lib in cfg.libraries], timeout=3600)
    return {'cartridges_data': cartouches, 'libraries': [{'id': l.id, 'name': l.name, 'serial': l.serial,
                                                          'cartridges': len(l.cartridges)} for l in cfg.libraries],
            'mhvtl': rep.get('mhvtl', []), 'cartridges_copied': rep.get('cartridges', 0),
            'cartridge_bytes': rep.get('cartridge_bytes', 0)}


def creer(phrase: str, cartouches: bool) -> dict:
    return ab.sauvegarder(appli=APPLI, version=__version__, hote=hostname(), phrase=phrase,
                          preparer=lambda d: preparer(d, cartouches), dossier_sortie=local_dir())


def retention_locale(garder: int) -> list[str]:
    d = local_dir()
    partis = ab.a_supprimer(sorted(os.listdir(d)), APPLI, hostname(), garder)
    for n in partis:
        os.unlink(os.path.join(d, n))
    return partis


def local_files() -> list[dict]:
    out = []
    d = local_dir()
    for n in sorted(os.listdir(d), reverse=True):
        p = os.path.join(d, n)
        if not ab.NOM_RE.match(n) or not os.path.isfile(p):
            continue
        try:
            e = ab.lire_entete(p)
            out.append({'nom': n, 'taille': e['taille'], 'app': e['app'], 'version': e['version'],
                        'created': e['created'], 'host': e['host']})
        except ab.ErreurSauvegarde as x:
            out.append({'nom': n, 'taille': os.path.getsize(p), 'error': x.code})
    return out


def local_path(nom: str) -> str:
    p = os.path.join(local_dir(), ab.nom_valide(nom))
    if not os.path.isfile(p):
        raise auth.kerr(404, 'sauvegarde.introuvable')
    return p


# ---------------------------------------------------------------- lancement

def _etat(**kw):
    st = run_state()
    st.update(kw)
    store.write_json('appbackup-state.json', st, 0o640)


def _prendre():
    """Place prise (une seule sauvegarde à la fois) et travail annoncé DÈS la demande : refusés tout de suite, ou menés au bout.
    Rend la fonction qui libère tout, appelable d'un autre fil."""
    if not RUN_LOCK.acquire(blocking=False):
        raise auth.kerr(409, 'sauvegarde.en_cours')
    try:
        fermer = travaux.ouvrir('sauvegarde')
    except BaseException:
        RUN_LOCK.release()
        raise

    def rendre():
        fermer()
        RUN_LOCK.release()
    return rendre


def lancer(trigger: str, actor: str, ip: str | None = None, phrase: str | None = None, envoyer: bool | None = None,
           cartouches: bool | None = None) -> dict:
    rendre = _prendre()
    try:
        return _lancer(trigger, actor, ip, phrase, envoyer, cartouches)
    finally:
        rendre()


def _lancer(trigger: str, actor: str, ip: str | None = None, phrase: str | None = None, envoyer: bool | None = None,
            cartouches: bool | None = None) -> dict:
    """Crée un fichier .kbak, l'envoie à la destination (planifiée, ou manuelle si envoyer), applique la rétention.
    Une seule sauvegarde à la fois. Résultat (réussite ou échec) dans appbackup-state.json et au journal d'audit ;
    un échec est aussi écrit dans syslog en erreur et remonte comme problème (alertes par e-mail)."""
    t0 = time.time()
    r = settings()
    phrase = phrase or secrets().get('passphrase')
    if not phrase:
        raise auth.kerr(409, 'sauvegarde.phrase_absente')
    if cartouches is None:
        cartouches = bool(r['options'].get(OPTION_CARTOUCHES))
    envoyer = (trigger == 'scheduled') if envoyer is None else envoyer
    _etat(running={'since': int(t0), 'trigger': trigger})
    res = {'trigger': trigger, 'ts': int(t0), 'actor': str(actor)}
    try:
        info = creer(phrase, cartouches)
        res.update(file=info['fichier'], size=info['taille'], elements=info['elements'], cartridges=cartouches)
        if envoyer:
            if not r['destination'].get('hote'):
                raise auth.kerr(409, 'sauvegarde.destination_absente')
            dst = destination(r)
            dst.envoyer(info['chemin'], info['fichier'])
            res['destination'] = dst.decrire()
            res['removed_remote'] = dst.appliquer_retention(APPLI, hostname(), r['retention'])
        res['removed_local'] = retention_locale(r['retention'])
        res.update(ok=True, duration=round(time.time() - t0, 1))
        _etat(running=None, last=res, last_ok=res)
        store.audit(actor, 'appbackup.run', {k: res.get(k) for k in ('trigger', 'file', 'size', 'destination',
                                                                       'removed_remote', 'cartridges')},
                    ip, method='system' if trigger == 'scheduled' else None)
        return res
    except Exception as e:
        err = e.message('en') if isinstance(e, ab.ErreurSauvegarde) else \
            (_detail(e.detail) if hasattr(e, 'detail') else f'{type(e).__name__}: {e}')
        res.update(ok=False, error=err, error_fr=e.message('fr') if isinstance(e, ab.ErreurSauvegarde) else err,
                   duration=round(time.time() - t0, 1))
        _etat(running=None, last=res, last_error=res)
        store.audit(actor, 'appbackup.run.failed', {'trigger': trigger, 'error': err}, ip,
                    method='system' if trigger == 'scheduled' else None)
        log.error('sauvegarde de l\'application en échec (%s) : %s', trigger, err)
        raise


def _detail(d) -> str:
    if isinstance(d, dict) and d.get('key'):
        from .. import messages
        return messages.text(d['key'], 'en', **(d.get('params') or {}))
    return str(d)


def lancer_en_fond(trigger: str, actor: str, ip: str | None, **kw):
    rendre = _prendre()

    def f():
        try:
            _lancer(trigger, actor, ip, **kw)
        except Exception:
            pass            # résultat dans appbackup-state.json et au journal d'audit
        finally:
            rendre()
    try:
        threading.Thread(target=f, name='kassette-appbackup-run', daemon=True).start()
    except BaseException:
        rendre()
        raise


def tick(maintenant: _dt.datetime | None = None) -> bool:
    """Sauvegarde planifiée : lancée si une échéance est passée depuis la dernière tentative (une seule fois après
    un arrêt de l'appliance, sans rattrapage multiple)."""
    maintenant = maintenant or _dt.datetime.now().astimezone()
    r = settings()
    if not ab.a_lancer(r, run_state().get('last_attempt'), maintenant):
        return False
    try:
        rendre = _prendre()
    except (Refus, HTTPException):          # mise en service, ou autre sauvegarde : essai au tour suivant
        return False
    try:
        _etat(last_attempt=int(maintenant.timestamp()))
        _lancer('scheduled', 'system', None)
    except Exception:
        pass
    finally:
        rendre()
    return True


def scheduler() -> threading.Thread:
    def boucle():
        while True:
            try:
                tick()
            except Exception:
                pass
            time.sleep(20)
    f = threading.Thread(target=boucle, name='kassette-appbackup', daemon=True)
    f.start()
    return f


def problem() -> dict | None:
    """Problème des alertes : dernière sauvegarde en échec."""
    last = run_state().get('last')
    if last and not last.get('ok'):
        return {'id': 'appbackup', 'level': 'error',
                'fr': f"Sauvegarde de l'application en échec : {last.get('error_fr') or last.get('error')}",
                'en': f"Application backup failed: {last.get('error')}"}
    return None


# ---------------------------------------------------------------- restauration

def _lire_etat(d: str) -> tuple[Config, Secrets]:
    api = os.path.join(d, 'api')
    try:
        cfg = Config.model_validate_json(open(os.path.join(api, 'config.json'), encoding='utf-8').read())
        p = os.path.join(api, 'secrets.json')
        sec = Secrets.model_validate_json(open(p, encoding='utf-8').read()) if os.path.exists(p) else Secrets()
    except (OSError, ValueError) as e:
        raise ab.ErreurSauvegarde('integrite', detail=f'config.json / secrets.json : {str(e)[:200]}') from None
    try:
        administration.lire_base(os.path.join(api, BASE))
    except ValueError as e:
        raise ab.ErreurSauvegarde('integrite', detail=f'{BASE} : {str(e)[:200]}') from None
    return cfg, sec


def appliquer(d: str, socle) -> dict:
    """Remet l'état contenu dans `d` (data/ de la sauvegarde) : bandes d'abord ; en échec, celles d'avant sont remises et rien d'autre
    n'a changé. Nom, réseau et heure restent ceux de la machine."""
    cfg, sec = _lire_etat(d)
    api = os.path.join(d, 'api')
    place, place_sec = store.load_config(), store.load_secrets()
    cart = os.path.isdir(os.path.join(d, 'cartridges'))
    try:
        moteur = agent.call('appbackup_restore', dossier=d if cart else None, config=cfg.model_dump(mode='json'), chap=sec.chap,
                            timeout=3600)
    except agent.AgentError:
        try:
            agent.call('apply', config=place.model_dump(mode='json'), chap=place_sec.chap, force=True, timeout=600)
        except agent.AgentError as e:
            log.error('bibliothèques d\'avant la restauration non remises : %s', e)
        raise
    with store.LOCK:
        for n in FICHIERS + SECRETS_SOCLE:
            src, dst = os.path.join(api, n), os.path.join(store.DIR, n)
            if os.path.isfile(src):
                os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
                tmp = dst + '.tmp'
                shutil.copyfile(src, tmp)
                os.chmod(tmp, 0o600)
                os.replace(tmp, dst)
            else:
                store.remove(n)
        # accès de la sauvegarde, restaurée sur ordre de l'administrateur : ce sont maintenant ceux que la machine garde
        refus = socle.apres_restauration(os.path.join(api, BASE))
    store.save_config(cfg, 'sauvegarde restaurée')
    return {'libraries': [l.name for l in cfg.libraries], 'engine': moteur, **({'access_error': refus} if refus else {})}


def _certificat(d: str) -> dict | None:
    """Certificat de la sauvegarde, s'il diffère de celui en service."""
    lus = []
    for dossier in (os.path.join(d, 'api', 'tls'), etat.TLS):
        try:
            lus.append([open(os.path.join(dossier, n), encoding='ascii').read() for n in TLS])
        except (OSError, ValueError):
            lus.append(None)
    return {'certificat': lus[0][0], 'cle': lus[0][1]} if lus[0] and lus[0] != lus[1] else None


def restaurer(chemin: str, phrase: str, actor: str, ip: str | None, socle) -> dict:
    """Contrôles (appli, version, phrase, intégrité), sauvegarde automatique de l'état courant, restauration, puis certificat : le
    service est alors relancé par root."""
    if store.enregistreur is not None:
        store.enregistreur.exiger()          # sinon la bandothèque restaurée ne serait pas signée
    if not RUN_LOCK.acquire(timeout=5):      # pas de restauration pendant une sauvegarde
        raise auth.kerr(409, 'sauvegarde.en_cours')
    out, cert = {}, []
    try:
        def avant():
            p = secrets().get('passphrase') or phrase
            i = creer(p, False)
            return {'file': i['fichier'], 'size': i['taille'],
                    'passphrase': 'scheduled' if secrets().get('passphrase') else 'restore'}

        def appl(d, _manifest):
            out.update(appliquer(d, socle))
            cert.append(_certificat(d))
        with travaux.en_cours('restauration', seul=True):
            r = ab.restaurer(chemin, phrase, appli=APPLI, version_installee=__version__, appliquer=appl, avant=avant)
            e = r['entete']
            store.audit(actor, 'appbackup.restore', {'file': os.path.basename(chemin), 'version': e['version'], 'host': e['host'],
                                                     'before': (r['avant'] or {}).get('file')}, ip)
            _etat(last_restore={'ts': int(time.time()), 'file': os.path.basename(chemin), 'host': e['host'], 'version': e['version']})
            out['tls_changed'] = False
            if cert[0] and socle.moteur.actif():
                try:
                    out['tls_changed'] = bool(socle.moteur.appeler('certificat_reprendre', **cert[0]).get('change'))
                except HTTPException as x:
                    out['tls_error'] = str(x.detail)
    finally:
        RUN_LOCK.release()
    return {'restored': {'file': os.path.basename(chemin), 'version': e['version'], 'created': e['created'], 'host': e['host']},
            'before': r['avant'], **out}


def apercu(chemin: str, phrase: str) -> dict:
    a = ab.apercu(chemin, phrase, APPLI, __version__)
    a['entete'] = dict({k: a['entete'].get(k) for k in ('app', 'version', 'created', 'host', 'sha256')},
                       fichier=os.path.basename(chemin), taille=os.path.getsize(chemin))
    return a


def recuperer(nom: str, r: dict | None = None, password: str | None = None) -> str:
    """Copie locale d'un fichier de la destination (pour restaurer) ; rend son chemin."""
    nom = ab.nom_valide(nom)
    cible = os.path.join(local_dir(), nom)
    tmp = cible + '.partiel'
    try:
        destination(r, password).recuperer(nom, tmp)
        ab.lire_entete(tmp)
        os.chmod(tmp, 0o600)
        os.replace(tmp, cible)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return cible
