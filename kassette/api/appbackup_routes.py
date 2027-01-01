# SPDX-License-Identifier: AGPL-3.0-or-later
"""API /api/v1/appbackup : sauvegarde de l'application (administrateur) et restauration depuis l'assistant de
premier démarrage (/api/v1/setup/restore/…, session d'enrôlement ouverte avec le code affiché sur la console)."""
from __future__ import annotations

import contextlib
import os

from fastapi import APIRouter, Body, Depends, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from .. import appbackup as ab, travaux
from . import appbackup_svc as svc
from . import session as auth, store
from .session import ip

router = APIRouter()
UPLOAD_MAX = 64 << 30


# ---------------------------------------------------------------- administration

@router.get('/api/v1/appbackup')
def appbackup_get(user: auth.User = Depends(auth.need('admin'))):
    return {'settings': svc.public_settings(), 'state': svc.summary(), 'local': svc.local_files(),
            'ports': ab.PORTS_DESTINATION, 'hostname': svc.hostname()}


@router.get('/api/v1/appbackup/settings')
def settings_get(user: auth.User = Depends(auth.need('admin'))):
    return svc.public_settings()


def _regler(request: Request, body: dict, user) -> dict:
    r = svc.save_settings(body)
    store.audit(user, 'appbackup.settings', {k: r[k] for k in ('actif', 'frequence', 'heure', 'jour', 'retention',
                                                               'options')}
                | {'destination': {k: v for k, v in r['destination'].items() if v not in ('', None)},
                   'password': 'changed' if body.get('password') is not None else 'unchanged',
                   'passphrase': 'changed' if body.get('passphrase') is not None else 'unchanged'}, ip(request))
    return svc.public_settings()


@router.put('/api/v1/appbackup/settings')
def settings_put(request: Request, body: dict = Body(...), user: auth.User = Depends(auth.need('admin'))):
    preuve = body.pop('reauth_password', None)
    if svc.sort_les_secrets(body) or svc.reduit(body):
        auth.reauth(user, preuve, request)
    return _regler(request, body, user)


class TestIn(BaseModel):
    destination: dict | None = None
    password: str | None = Field(None, max_length=500)


def _essayer(request: Request, body: TestIn, user) -> dict:
    r = dict(svc.settings(), destination=body.destination) if body.destination else svc.settings()
    if not r['destination'].get('hote'):
        raise auth.kerr(409, 'sauvegarde.destination_absente')
    try:
        res = svc.destination(r, body.password).tester()
    except ab.ErreurSauvegarde as e:
        store.audit(user, 'appbackup.test.failed', {'error': e.message('en')}, ip(request))
        raise
    store.audit(user, 'appbackup.test', {'destination': res['destination']}, ip(request))
    return res


@router.post('/api/v1/appbackup/test')
def destination_test(request: Request, body: TestIn = Body(default=TestIn()),
                     user: auth.User = Depends(auth.need('admin'))):
    return _essayer(request, body, user)


def _reglages(destination: dict | None) -> dict:
    """Destination donnée (assistant, autre partage) ou destination enregistrée."""
    if destination:
        return dict(ab.reglages_defaut(), destination=ab.valider_destination(destination))
    r = svc.settings()
    if not r['destination'].get('hote'):
        raise auth.kerr(409, 'sauvegarde.destination_absente')
    return r


@router.get('/api/v1/appbackup/destination')
def destination_list(user: auth.User = Depends(auth.need('admin'))):
    dst = svc.destination(_reglages(None))
    return {'destination': dst.decrire(), 'files': dst.lister()}


@router.post('/api/v1/appbackup/destination')
def destination_list_other(body: TestIn, user: auth.User = Depends(auth.need('admin'))):
    """Fichiers d'une autre destination (mot de passe donné, rien n'est enregistré)."""
    dst = svc.destination(_reglages(body.destination), body.password if body.destination else None)
    return {'destination': dst.decrire(), 'files': dst.lister()}


class RunIn(auth.Reauth):
    passphrase: str | None = Field(None, max_length=1024)
    send: bool = False                 # envoyer aussi à la destination
    cartridges: bool | None = None     # None : réglage enregistré
    wait: bool = False


@router.post('/api/v1/appbackup/run')
def run(request: Request, body: RunIn = Body(default=RunIn()), user: auth.User = Depends(auth.need('admin'))):
    if body.passphrase:                      # phrase choisie par l'appelant : il pourrait ouvrir le fichier
        auth.reauth(user, body, request)
    kw = {'phrase': body.passphrase or None, 'envoyer': body.send, 'cartouches': body.cartridges}
    if body.wait:
        return svc.lancer('manual', user, ip(request), **kw)
    if not (body.passphrase or svc.secrets().get('passphrase')):
        raise auth.kerr(409, 'sauvegarde.phrase_absente')
    svc.lancer_en_fond('manual', user, ip(request), **kw)
    return {'started': True}


@router.get('/api/v1/appbackup/files/{name}')
def download(name: str, request: Request, user: auth.User = Depends(auth.need('admin'))):
    p = svc.local_path(name)
    store.audit(user, 'appbackup.download', {'file': name}, ip(request))
    return FileResponse(p, media_type='application/octet-stream', filename=name)


@router.delete('/api/v1/appbackup/files/{name}')
def delete(name: str, request: Request, user: auth.User = Depends(auth.need('admin'))):
    os.unlink(svc.local_path(name))
    store.audit(user, 'appbackup.delete', {'file': name}, ip(request))
    return {'ok': True}


async def _recevoir(request: Request, name: str) -> dict:
    """Fichier envoyé par le navigateur (corps brut, en flux) rangé avec les sauvegardes locales."""
    nom = ab.nom_valide(name)
    cible = os.path.join(svc.local_dir(), nom)
    tmp = cible + '.partiel'
    n = 0
    try:
        with open(tmp, 'wb') as f:
            os.fchmod(f.fileno(), 0o600)
            async for morceau in request.stream():
                n += len(morceau)
                if n > UPLOAD_MAX:
                    raise ab.ErreurSauvegarde('champ', champ='taille')
                f.write(morceau)
        e = ab.lire_entete(tmp)
        ab.verifier_compatibilite(e, svc.APPLI, svc.__version__)
        os.replace(tmp, cible)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return {'name': nom, 'size': n, 'header': {k: e.get(k) for k in ('app', 'version', 'created', 'host')}}


@router.post('/api/v1/appbackup/upload')
async def upload(request: Request, name: str, user: auth.User = Depends(auth.need('admin'))):
    r = await _recevoir(request, name)
    store.audit(user, 'appbackup.upload', {'file': r['name'], 'size': r['size']}, ip(request))
    return r


class Source(BaseModel):
    source: str = Field('local', pattern=r'^(local|destination)$')
    name: str = Field(max_length=220)
    passphrase: str = Field(max_length=1024)
    destination: dict | None = None                 # destination donnée ; absente : destination enregistrée
    destination_password: str | None = Field(None, max_length=500)


def _chemin(body) -> str:
    if body.source == 'destination':
        return svc.recuperer(body.name, _reglages(body.destination),
                             (body.destination_password or '') if body.destination else None)
    return svc.local_path(body.name)


@router.post('/api/v1/appbackup/preview')
def preview(body: Source, user: auth.User = Depends(auth.need('admin'))):
    return svc.apercu(_chemin(body), body.passphrase)


class RestoreIn(Source, auth.Reauth):
    pass


@router.post('/api/v1/appbackup/restore')
def restore(body: RestoreIn, request: Request, user: auth.User = Depends(auth.need('admin'))):
    auth.reauth(user, body, request)
    return svc.restaurer(_chemin(body), body.passphrase, user, ip(request), request.app.state.socle)


# ---------------------------------------------------------------- assistant de premier démarrage

def _enrolement(request: Request, session: str | None):
    """Session ouverte par le code de premier accès (POST /api/v1/setup/start), tant qu'aucun administrateur n'existe. Rend les
    accès du socle, dont le frein par adresse sert aux essais de phrase de passe."""
    acces = request.app.state.socle.acces
    if not acces.besoin_enrolement():
        raise auth.kerr(409, 'enrol.deja_fait')
    acces._session_setup(session or '')
    acces.freiner(ip(request))
    return acces


@contextlib.contextmanager
def _essai_phrase(acces, request: Request):
    """Essai compté avant le calcul (demandes lancées ensemble comprises), rendu si la phrase de passe est bonne."""
    with acces.essai(ip(request)) as e:
        try:
            yield
        except ab.ErreurSauvegarde as x:
            if x.code == 'phrase':
                acces.echec(ip(request), 'setup', 'setup', 'restore', essai=e)
            raise


@router.post('/api/v1/setup/restore/upload')
async def setup_upload(request: Request, name: str, session: str):
    _enrolement(request, session)
    with travaux.en_cours('envoi'):              # route publique : annoncé une fois la session d'enrôlement contrôlée
        r = await _recevoir(request, name)
    store.audit('setup', 'appbackup.upload', {'file': r['name'], 'size': r['size']}, ip(request), method='setup')
    return r


class SetupDest(BaseModel):
    session: str = Field(max_length=500)
    destination: dict
    destination_password: str | None = Field(None, max_length=500)


@router.post('/api/v1/setup/restore/destination')
def setup_destination(body: SetupDest, request: Request):
    _enrolement(request, body.session)
    dst = svc.destination(_reglages(body.destination), body.destination_password or '')
    return {'destination': dst.decrire(), 'files': dst.lister()}


class SetupSource(Source):
    session: str = Field(max_length=500)


def _setup_chemin(body: SetupSource) -> str:
    if body.source == 'destination' and not body.destination:
        raise auth.kerr(409, 'sauvegarde.destination_absente')
    return _chemin(body)


@router.post('/api/v1/setup/restore/preview')
def setup_preview(body: SetupSource, request: Request):
    acces = _enrolement(request, body.session)
    with _essai_phrase(acces, request):
        return svc.apercu(_setup_chemin(body), body.passphrase)


@router.post('/api/v1/setup/restore/apply')
def setup_apply(body: SetupSource, request: Request):
    acces = _enrolement(request, body.session)
    with _essai_phrase(acces, request):
        return svc.restaurer(_setup_chemin(body), body.passphrase, 'setup', ip(request), request.app.state.socle)


# étape « Sauvegarde » : après la création de l'administrateur, avec la session de l'assistant (pas de cookie de connexion)

def _assistant(request: Request, session) -> auth.User:
    return auth.User(request.app.state.socle.acces.setup_identite(str(session or '')))


@router.put('/api/v1/setup/appbackup')
def setup_settings(request: Request, body: dict = Body(...)):
    return _regler(request, body, _assistant(request, body.pop('session', None)))


class SetupTest(TestIn):
    session: str = Field(max_length=500)


@router.post('/api/v1/setup/appbackup/test')
def setup_test(body: SetupTest, request: Request):
    return _essayer(request, body, _assistant(request, body.session))
