# SPDX-License-Identifier: AGPL-3.0-or-later
"""API REST et interface web, sous le compte du service. Comptes, sessions, jetons, alertes, journaux, page Sécurité et assistants :
administration commune (kassette/administration.py) ; configuration signée, mises à jour et accès système : ksocle.appliance."""
from __future__ import annotations

import asyncio
import contextlib
import os
import re
import socket
import time
from pathlib import Path

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from ksocle.admin.messages import Refus
from ksocle.appliance import sante
from ksocle.appliance.page import installer as installer_immuable
from ksocle.cache import installer_cache
from pydantic import BaseModel, Field

from .. import __version__, appbackup as ab, configfile, listes, messages, mhvtl, travaux
from ..administration import Administration
from ..model import BARCODE_RE, IQN_RE, NAME_RE, SUFFIX, Cartridge, Config, Initiator, Library, Secrets, cartridge_range, json_schema
from . import agent, appbackup_routes, appbackup_svc, etat, session as auth, store
from .session import ip

STATIC = os.path.join(os.path.dirname(__file__), 'static')
routes = APIRouter()                     # routes de kassette ; creer() en fait le service
EN_PAUSE = 'update being put into service: try again in a moment'      # agent/occupation.py
_LIVE: dict[int, tuple[float, dict]] = {}


def _err(req: Request, detail, status: int, headers=None):
    body = {'detail': messages.localize(detail, messages.lang_of(req.headers))}
    if isinstance(detail, dict) and detail.get('key'):   # message commun : clé et paramètres pour l'interface
        body.update(key=detail['key'], params=detail.get('params') or {})
    return JSONResponse(body, status_code=status, headers=headers)


async def _agent_err(req, exc):
    return _pause(req) if str(exc) == EN_PAUSE else _err(req, str(exc), 409)


async def _refus(req, e: Refus):
    return JSONResponse(e.corps(messages.lang_of(req.headers)), e.code, {'Retry-After': '60'} if e.code == 503 else None)


def _pause(req):
    return _err(req, {'key': 'travaux.pause'}, 503, {'Retry-After': '60'})


async def _appbackup_err(req, exc):
    status = {'destination': 502, 'outil': 500, 'phrase': 403}.get(exc.code, 422)
    return JSONResponse({'detail': exc.message(messages.lang_of(req.headers)), 'code': exc.code}, status_code=status)


async def _cfg_err(req, exc):
    return _err(req, str(exc), 422)


async def _abime_err(req, exc):
    return _err(req, messages.text('etat.abime', messages.lang_of(req.headers), fichier=exc.nom), 503)


async def _http_err(req, exc):
    return _err(req, exc.detail, exc.status_code, getattr(exc, 'headers', None))


async def _validation_err(req, exc):
    return _err(req, jsonable_encoder(exc.errors(), exclude={'input', 'ctx', 'url'}), 422)


ERREURS = {store.FichierAbime: _abime_err, agent.AgentError: _agent_err, ab.ErreurSauvegarde: _appbackup_err,
           configfile.ConfigFileError: _cfg_err, StarletteHTTPException: _http_err, RequestValidationError: _validation_err}


# ---------------------------------------------------------------- configuration et application

def sync_positions(cfg: Config) -> Config:
    """Recale l'emplacement des cartouches de la configuration sur l'état réel (le logiciel de sauvegarde déplace
    les cartouches). Une cartouche dans un lecteur compte pour son emplacement d'origine ; dans la porte, sans
    emplacement ; une cartouche vue dans la bibliothèque mais absente de la configuration y est ajoutée."""
    for lib in cfg.libraries:
        try:
            st = agent.call('status', libraries=[{'id': lib.id, 'serial': lib.serial}])['libraries'][0]
        except agent.AgentError:
            continue
        inv = st.get('inventory')
        if not inv:
            continue
        where: dict[str, int | None] = {}
        for s in inv['slots']:
            if s['full'] and s['barcode']:
                where[s['barcode']] = s['element']
        for d in inv['drives']:
            if d['full'] and d['barcode']:
                where[d['barcode']] = d['from_slot']
        for m in inv['map']:
            if m['full'] and m['barcode']:
                where[m['barcode']] = None
        known = {c.barcode for c in lib.cartridges}
        for c in lib.cartridges:
            c.slot = where.get(c.barcode)
        for bc, slot in where.items():
            if bc not in known:
                kind = 'clean' if bc.startswith('CLN') else ('worm' if bc[6:] == SUFFIX[lib.generation][1] else 'data')
                lib.cartridges.append(Cartridge(barcode=bc, slot=slot, type=kind))
        # deux cartouches revendiquant le même emplacement (cartouche dans un lecteur + autre posée depuis) :
        # la seconde perd son emplacement
        seen = set()
        for c in lib.cartridges:
            if c.slot is not None:
                if c.slot in seen or c.slot > lib.slots:
                    c.slot = None
                seen.add(c.slot)
    return Config.model_validate(cfg.model_dump())


def apply(cfg: Config, actor: str, action: str, detail: dict, request: Request, force: bool = False,
          sec: Secrets | None = None) -> dict:
    """Changement des bibliothèques ou de l'export : refusé d'abord s'il ne pouvait pas être signé, puis appliqué, enregistré et signé."""
    if store.enregistreur is not None:
        store.enregistreur.exiger()
    cfg = Config.model_validate(cfg.model_dump())
    sec = sec or store.load_secrets()
    created = listes.completer(cfg, sec)
    rep = agent.call('apply', config=cfg.model_dump(mode='json'), chap=sec.chap, force=force)
    store.save_secrets(sec)
    store.save_config(cfg, action, actor)
    _LIVE.clear()
    store.audit(actor, action, dict(detail, restart=rep.get('restart')), ip(request))
    return {'report': rep, 'chap_created': created}


def lib_or_404(cfg: Config, lib_id: int) -> Library:
    lib = cfg.library(lib_id)
    if not lib:
        raise HTTPException(404, 'library not found')
    return lib


# ---------------------------------------------------------------- état

def lib_units(lib: Library) -> list[str]:
    return [f'vtllibrary@{lib.id}.service'] + [f'vtltape@{lib.id + n}.service' for n in range(1, lib.drives + 1)]


def live(lib: Library, max_age: float = 2.0) -> dict:
    now = time.time()
    c = _LIVE.get(lib.id)
    if c and now - c[0] < max_age:
        return c[1]
    full = agent.call('status', libraries=[{'id': lib.id, 'serial': lib.serial}], timeout=60)
    st = full['libraries'][0]
    # état des démons de la bibliothèque et de l'export : progression affichée pendant le démarrage
    names = lib_units(lib)
    st['units'] = {u: full['units'].get(u, 'dead') for u in names}
    st['fabrics_unit'] = full['units'].get('mhvtl-fabrics.service', 'dead')
    _LIVE[lib.id] = (now, st)
    return st


def loc_errors(obj, request: Request):
    """Champs « error » / « …_error » d'une réponse d'état traduits dans la langue de l'interface."""
    lang = messages.lang_of(request.headers)
    if lang != 'fr':
        return obj
    def walk(o):
        if isinstance(o, dict):
            return {k: (messages.to_fr(v) if isinstance(v, str) and (k == 'error' or k.endswith('_error')) else walk(v))
                    for k, v in o.items()}
        if isinstance(o, list):
            return [walk(x) for x in o]
        return o
    return walk(obj)


@routes.get('/api/v1/status')
def status(request: Request, user: auth.User = Depends(auth.need('reader'))):
    cfg = store.load_config()
    st = agent.call('status', libraries=[{'id': l.id, 'serial': l.serial} for l in cfg.libraries], timeout=60)
    info = agent.call('system_info')
    targets = {t['id']: t for t in st['fabrics'].get('targets', [])}
    libs = []
    for lib, ls in zip(cfg.libraries, st['libraries']):
        t = targets.get(lib.id, {})
        libs.append({'library': lib.model_dump(mode='json'), 'live': ls,
                     'target': mhvtl.target_name(cfg, lib), 'export': t,
                     'sessions': [i['name'] for i in t.get('initiators', []) if i.get('logged_in')],
                     'units': {u: s for u, s in st['units'].items()
                               if u == f'vtllibrary@{lib.id}.service' or
                               any(u == f'vtltape@{lib.id + n}.service' for n in range(1, lib.drives + 1))}})
    return loc_errors({'system': info, 'disk': st['disk'], 'units': st['units'], 'libraries': libs,
                       'mhvtl_version': st['mhvtl_version'], 'version': __version__, 'portal': portal_hint(cfg, info),
                       'base_name': mhvtl.base_name(cfg), 'iscsi': cfg.iscsi.model_dump(mode='json'),
                       'fabrics_error': st['fabrics'].get('error'), 'appbackup': appbackup_svc.summary()}, request)


def portal_hint(cfg: Config, info: dict) -> list[str]:
    if cfg.iscsi.portals:
        return cfg.iscsi.portals
    return [f"{a['address'].split('/')[0]}:3260" for a in info.get('addresses', [])]


@routes.get('/api/v1/libraries/{lib_id}/live')
def library_live(lib_id: int, request: Request, user: auth.User = Depends(auth.need('reader'))):
    cfg = store.load_config()
    lib = lib_or_404(cfg, lib_id)
    st = live(lib)
    fab = agent.call('fabrics_status')
    t = next((x for x in fab.get('targets', []) if x.get('id') == lib.id), {})
    media = {m['barcode']: m['disk_bytes'] for m in agent.call('media_list', lib_id=lib.id)}
    return loc_errors({'library': lib.model_dump(mode='json'), 'live': st, 'export': t,
                       'sessions': [i['name'] for i in t.get('initiators', []) if i.get('logged_in')],
                       'media': media}, request)


# ---------------------------------------------------------------- bibliothèques

class InitiatorIn(BaseModel):
    iqn: str = Field(pattern=IQN_RE, max_length=223)
    chap: bool = True
    chap_user: str | None = Field(None, pattern=r'^[!-~]{1,255}$')
    comment: str = Field('', max_length=200)


class LibraryIn(BaseModel):
    name: str = Field(pattern=NAME_RE)
    profile: str = Field('ibm', pattern=r'^(ibm|generic)$')
    generation: str = Field('LTO9', pattern=r'^LTO(5|6|7|8|9|10)$')
    drives: int = Field(2, ge=1, le=8)
    slots: int = Field(24, ge=4, le=500)
    map_slots: int = Field(4, ge=1, le=16)
    capacity_mb: int = Field(51200, ge=100, le=40_000_000)
    compression: str = Field('zstd', pattern=r'^(zstd|lz4|lzo|zlib|off)$')
    barcode_prefix: str = Field('KAS', pattern=r'^[A-Z]{1,5}$')
    barcode_start: int = Field(1, ge=0)
    cartridges: int = Field(10, ge=0, le=500)
    cleaning: int = Field(1, ge=0, le=10)
    initiators: list[InitiatorIn] = Field(default_factory=list, max_length=32)
    demo_mode: bool = False


def to_initiators(lib_name: str, items: list[InitiatorIn], old: list[Initiator] | None = None) -> list[Initiator]:
    """Nom CHAP : celui donné, sinon celui déjà attribué à cet initiateur (le secret reste valable), sinon généré."""
    prev = {i.iqn: i for i in old or []}
    out = []
    for n, i in enumerate(items):
        user = None
        if i.chap:
            user = i.chap_user or (prev[i.iqn].chap_user if i.iqn in prev and prev[i.iqn].chap_user else None) \
                or f'kassette-{lib_name}-{n + 1}'
        out.append(Initiator(iqn=i.iqn, chap_user=user, comment=i.comment))
    return out


@routes.post('/api/v1/libraries')
def library_create(body: LibraryIn, request: Request, user: auth.User = Depends(auth.need('operator'))):
    cfg = sync_positions(store.load_config())
    if cfg.library(body.name):
        raise HTTPException(409, 'a library with this name already exists')
    used = {l.id for l in cfg.libraries}
    free = [i for i in range(10, 100, 10) if i not in used]
    if not free:
        raise HTTPException(409, 'nine libraries at most')
    lid = free[0]
    if body.cartridges + body.cleaning > body.slots:
        raise HTTPException(422, 'more cartridges than storage slots')
    bcs = cartridge_range(body.barcode_prefix, body.barcode_start, body.cartridges, body.generation) \
        if body.cartridges else []
    cln = cartridge_range('CLN', 1, body.cleaning, body.generation, 'clean') if body.cleaning else []
    taken = {c.barcode for l in cfg.libraries for c in l.cartridges}
    clash = sorted(set(bcs) & taken)
    if clash:
        raise HTTPException(409, f'barcodes already used: {", ".join(clash[:5])}')
    if set(cln) & taken:
        cln = []
    carts = [Cartridge(barcode=b, slot=i + 1) for i, b in enumerate(bcs)]
    carts += [Cartridge(barcode=b, slot=body.slots - i, type='clean') for i, b in enumerate(cln)]
    lib = Library(id=lid, name=body.name, profile=body.profile, generation=body.generation, drives=body.drives,
                  slots=body.slots, map_slots=body.map_slots, capacity_mb=body.capacity_mb,
                  compression=body.compression, cartridges=carts,
                  initiators=to_initiators(body.name, body.initiators), demo_mode=body.demo_mode)
    cfg.libraries.append(lib)
    return apply(cfg, user, 'library.create', {'library': body.name, 'id': lid}, request)


def ouvre(avant: Library, apres: Library) -> bool:
    """Le changement laisse entrer quelqu'un de plus sur des cartouches existantes : mode démo, initiateur ajouté, CHAP retiré."""
    chap = {i.iqn: bool(i.chap_user) for i in avant.initiators}
    return bool(apres.demo_mode and not avant.demo_mode
                or any(i.iqn not in chap or chap[i.iqn] and not i.chap_user for i in apres.initiators))


class LibraryPatch(auth.Reauth):
    drives: int | None = Field(None, ge=1, le=8)
    slots: int | None = Field(None, ge=4, le=500)
    map_slots: int | None = Field(None, ge=1, le=16)
    capacity_mb: int | None = Field(None, ge=100, le=40_000_000)
    compression: str | None = Field(None, pattern=r'^(zstd|lz4|lzo|zlib|off)$')
    initiators: list[InitiatorIn] | None = None
    demo_mode: bool | None = None
    force: bool = False


@routes.patch('/api/v1/libraries/{lib_id}')
def library_patch(lib_id: int, body: LibraryPatch, request: Request, user: auth.User = Depends(auth.need('operator'))):
    cfg = sync_positions(store.load_config())
    lib = lib_or_404(cfg, lib_id)
    place = lib.model_copy(deep=True)
    for k in ('drives', 'slots', 'map_slots', 'capacity_mb', 'compression', 'demo_mode'):
        v = getattr(body, k)
        if v is not None:
            setattr(lib, k, v)
    if body.initiators is not None:
        lib.initiators = to_initiators(lib.name, body.initiators, lib.initiators)
    try:
        cfg = Config.model_validate(cfg.model_dump())
    except Exception as e:
        raise HTTPException(422, f'invalid change: {e}') from None
    if ouvre(place, lib):
        auth.reauth(user, body, request)
    return apply(cfg, user, 'library.modify', {'library': lib.name, 'fields': body.model_dump(
                     exclude_none=True, exclude={'initiators', *auth.Reauth.model_fields})},
                 request, force=body.force)


Reauth = auth.Reauth


class Confirm(Reauth):
    name: str
    force: bool = False
    purge: bool = True


@routes.delete('/api/v1/libraries/{lib_id}')
def library_delete(lib_id: int, body: Confirm, request: Request, user: auth.User = Depends(auth.need('operator'))):
    cfg = store.load_config()
    lib = lib_or_404(cfg, lib_id)
    if body.name != lib.name:
        raise HTTPException(422, 'type the library name to confirm')
    auth.reauth(user, body, request)
    cfg.libraries = [l for l in cfg.libraries if l.id != lib_id]
    r = apply(cfg, user, 'library.delete', {'library': lib.name, 'purge': body.purge}, request, force=body.force)
    if body.purge:
        agent.call('library_purge', lib_id=lib_id)
    return r


class CartridgesIn(BaseModel):
    prefix: str = Field('KAS', pattern=r'^[A-Z]{1,5}$')
    start: int = Field(1, ge=0)
    count: int = Field(1, ge=1, le=500)
    kind: str = Field('data', pattern=r'^(data|worm|clean)$')
    force: bool = False


@routes.post('/api/v1/libraries/{lib_id}/cartridges')
def cartridges_add(lib_id: int, body: CartridgesIn, request: Request, user: auth.User = Depends(auth.need('operator'))):
    """Cartouches créées dans les emplacements libres (redémarrage de la bibliothèque, refusé si un initiateur est
    connecté : utiliser alors la porte d'import / export)."""
    cfg = sync_positions(store.load_config())
    lib = lib_or_404(cfg, lib_id)
    bcs = cartridge_range(body.prefix, body.start, body.count, lib.generation, body.kind)
    taken = {c.barcode for l in cfg.libraries for c in l.cartridges}
    clash = sorted(set(bcs) & taken)
    if clash:
        raise HTTPException(409, f'barcodes already used: {", ".join(clash[:5])}')
    used = {c.slot for c in lib.cartridges if c.slot}
    free = [s for s in range(1, lib.slots + 1) if s not in used]
    if len(free) < len(bcs):
        raise HTTPException(409, f'only {len(free)} free slots')
    for bc, s in zip(bcs, free):
        lib.cartridges.append(Cartridge(barcode=bc, slot=s, type=body.kind))
    return apply(cfg, user, 'cartridges.create', {'library': lib.name, 'barcodes': bcs}, request, force=body.force)


@routes.delete('/api/v1/libraries/{lib_id}/cartridges/{barcode}')
def cartridge_delete(lib_id: int, barcode: str, body: Confirm, request: Request, user: auth.User = Depends(auth.need('operator'))):
    if not re.fullmatch(BARCODE_RE, barcode):
        raise HTTPException(422, 'invalid barcode')
    if body.name != barcode:
        raise HTTPException(422, 'type the barcode to confirm')
    auth.reauth(user, body, request)
    cfg = sync_positions(store.load_config())
    lib = lib_or_404(cfg, lib_id)
    c = next((x for x in lib.cartridges if x.barcode == barcode), None)
    if not c:
        raise HTTPException(404, 'cartridge not found')
    lib.cartridges = [x for x in lib.cartridges if x.barcode != barcode]
    r = apply(cfg, user, 'cartridge.delete', {'library': lib.name, 'barcode': barcode}, request, force=body.force)
    agent.call('media_delete', lib_id=lib_id, barcode=barcode)
    return r


class MapIn(BaseModel):
    action: str = Field(pattern=r'^(open|close|load|empty)$')
    barcode: str | None = Field(None, pattern=BARCODE_RE)
    kind: str = Field('data', pattern=r'^(data|worm|clean)$')
    prefix: str | None = Field(None, pattern=r'^[A-Z]{1,5}$')
    start: int | None = Field(None, ge=0)


@routes.post('/api/v1/libraries/{lib_id}/map')
def map_action(lib_id: int, body: MapIn, request: Request, user: auth.User = Depends(auth.need('operator'))):
    cfg = store.load_config()
    lib = lib_or_404(cfg, lib_id)
    bc = body.barcode
    if body.action == 'load':
        if store.enregistreur is not None:
            store.enregistreur.exiger()
        if not bc and body.prefix is not None:
            bc = cartridge_range(body.prefix, body.start or 0, 1, lib.generation, body.kind)[0]
        if not bc:
            raise HTTPException(422, 'barcode required')
        other = next((l for l in cfg.libraries for c in l.cartridges if c.barcode == bc and l.id != lib.id), None)
        if other:
            raise HTTPException(409, f'{bc} belongs to library {other.name}')
        c = next((x for x in lib.cartridges if x.barcode == bc), None)
        if c and c.slot is not None:
            raise HTTPException(409, f'{bc} is already in the library (slot {c.slot})')
        if not c:
            Library.model_validate(dict(lib.model_dump(), cartridges=[{'barcode': bc, 'type': body.kind}]))
    out = agent.call('map', lib_id=lib.id, action=body.action, barcode=bc,
                     library=lib.model_dump(mode='json'), kind=body.kind)
    if body.action == 'load' and not any(x.barcode == bc for x in lib.cartridges):
        lib.cartridges.append(Cartridge(barcode=bc, slot=None, type=body.kind))
        store.save_config(Config.model_validate(cfg.model_dump()), f'map.{body.action}', user)
    _LIVE.pop(lib.id, None)
    store.audit(user, f'map.{body.action}', {'library': lib.name, 'barcode': bc, 'answer': out}, ip(request))
    return {'answer': out, 'barcode': bc}


class Reveal(Reauth):
    pass


@routes.post('/api/v1/libraries/{lib_id}/chap')
def chap_reveal(lib_id: int, body: Reveal, request: Request, user: auth.User = Depends(auth.need('admin'))):
    auth.reauth(user, body, request)
    cfg = store.load_config()
    lib = lib_or_404(cfg, lib_id)
    sec = store.load_secrets()
    store.audit(user, 'chap.reveal', {'library': lib.name}, ip(request))
    return {'target': mhvtl.target_name(cfg, lib),
            'initiators': [{'iqn': i.iqn, 'chap_user': i.chap_user, 'secret': sec.chap.get(f'{lib.id}/{i.iqn}')}
                           for i in lib.initiators]}


# ---------------------------------------------------------------- journal et audit

@routes.get('/api/v1/journal')
def journal(lines: int = 300, since: str | None = None, hide_self: bool = True, user: auth.User = Depends(auth.need('reader'))):
    return agent.call('journal', lines=lines, since=since, hide_self=hide_self)


# ---------------------------------------------------------------- fichier de configuration

class ExportIn(auth.Reauth):
    passphrase: str | None = Field(None, min_length=12, max_length=256)
    format: str = Field('yaml', pattern=r'^(yaml|json)$')
    comment: str = Field('', max_length=500)


@routes.post('/api/v1/config/file/export')
def config_export(body: ExportIn, request: Request, user: auth.User = Depends(auth.need('admin'))):
    if body.passphrase:                      # le fichier porte alors les secrets, chiffrés par une phrase choisie par l'appelant
        auth.reauth(user, body, request)
    cfg = sync_positions(store.load_config())
    txt = configfile.export(cfg, store.load_secrets(), body.passphrase, socket.gethostname(), body.format, body.comment)
    store.audit(user, 'config.file.export', {'secrets': bool(body.passphrase), 'format': body.format}, ip(request))
    return PlainTextResponse(txt, media_type='application/yaml' if body.format == 'yaml' else 'application/json')


class FileIn(BaseModel):
    content: str = Field(max_length=4 << 20)
    passphrase: str | None = Field(None, max_length=256)


@routes.post('/api/v1/config/file/preview')
def config_preview(body: FileIn, user: auth.User = Depends(auth.need('admin'))):
    new, sec = configfile.parse(body.content, body.passphrase or None)
    cur = sync_positions(store.load_config())
    return {'diff': configfile.diff(cur, new), 'secrets': {'chap': sorted(sec.chap)}}


class FileApply(FileIn, Reauth):
    sections: list[str]
    force: bool = False


@routes.post('/api/v1/config/file/apply')
def config_apply(body: FileApply, request: Request, user: auth.User = Depends(auth.need('admin'))):
    auth.reauth(user, body, request)
    new, nsec = configfile.parse(body.content, body.passphrase or None)
    merged = configfile.merge(sync_positions(store.load_config()), new, body.sections)
    sec = store.load_secrets()
    if 'libraries' in body.sections:
        sec.chap.update(nsec.chap)
    return apply(merged, user, 'config.file.apply', {'sections': body.sections}, request, force=body.force, sec=sec)


@routes.get('/api/v1/config/schema')
def config_schema():
    return json_schema()


# ---------------------------------------------------------------- système

@routes.get('/api/v1/system')
def system(user: auth.User = Depends(auth.need('reader'))):
    return {'info': agent.call('system_info'), 'iscsi': store.load_config().iscsi.model_dump(mode='json'), 'version': __version__}


class PowerIn(BaseModel):
    """Confirmation du moteur root : nom de la machine et mot de passe de l'appliance."""
    machine: str = Field(max_length=253)
    secret: str = Field(max_length=256)
    forcer: bool = False                     # interrompt ce qui est en cours


def moteur(request: Request):
    m = request.app.state.socle.moteur
    if not m.actif():
        raise HTTPException(404, 'immutable system not active on this machine')
    return m


@routes.post('/api/v1/system/poweroff')
def system_poweroff(body: PowerIn, request: Request, user: auth.User = Depends(auth.need('admin'))):
    """Machine éteinte. Redémarrage : page Système immuable."""
    r = moteur(request).appeler('eteindre', auteur=user, forcer=body.forcer,
                                confirmation={'machine': body.machine, 'utilisateur': str(user), 'secret': body.secret})
    try:
        store.audit(user, 'system.poweroff', {'forcer': True} if body.forcer else {}, ip(request))
    except Exception as e:  # noqa: BLE001 - base pleine : la machine s'arrête déjà
        print(f'system.poweroff : audit non écrit ({type(e).__name__} : {e})', flush=True)
    return r


# ---------------------------------------------------------------- Réglages (propres à kassette : export iSCSI)

class SettingsIn(auth.Reauth):
    iscsi: dict


@routes.get('/api/v1/settings')
def settings_get(user: auth.User = Depends(auth.need('reader'))):
    return {'iscsi': store.load_config().iscsi.model_dump(mode='json')}


@routes.put('/api/v1/settings')
def settings_put(body: SettingsIn, request: Request, user: auth.User = Depends(auth.need('admin'))):
    cfg = store.load_config()
    try:
        new = Config.model_validate(dict(cfg.model_dump(mode='json'), iscsi=body.iscsi))
    except Exception as e:
        raise HTTPException(422, f'invalid settings: {e}') from None
    if (new.iscsi.allowed_networks, new.iscsi.portals) != (cfg.iscsi.allowed_networks, cfg.iscsi.portals):
        auth.reauth(user, body, request)             # qui peut atteindre les cartouches
    return apply(new, user, 'settings.iscsi', new.iscsi.model_dump(mode='json'), request)


# ---------------------------------------------------------------- certificat HTTPS (écrit par root)

def tls_info() -> dict:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        pem = open(os.path.join(etat.TLS, 'cert.pem'), 'rb').read()
        c = x509.load_pem_x509_certificate(pem)
        try:
            san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            san = []
        return {'subject': c.subject.rfc4514_string(), 'issuer': c.issuer.rfc4514_string(),
                'not_before': int(c.not_valid_before_utc.timestamp()), 'not_after': int(c.not_valid_after_utc.timestamp()),
                'sha256': c.fingerprint(hashes.SHA256()).hex(':').upper(), 'san': san,
                'self_signed': c.subject == c.issuer}
    except (OSError, ValueError):
        return {}


@routes.get('/api/v1/system/tls')
def system_tls(user: auth.User = Depends(auth.need('reader'))):
    return tls_info()


class TlsIn(Reauth):
    cert: str = Field(max_length=100_000)
    key: str = Field(max_length=20_000)


@routes.put('/api/v1/system/tls')
def system_tls_put(body: TlsIn, request: Request, user: auth.User = Depends(auth.need('admin'))):
    """Certificat importé ; le service est relancé pour le présenter. Certificat autosigné refait : action `certificat_refaire` de la page
    Système immuable."""
    m = moteur(request)
    if '-----BEGIN CERTIFICATE-----' not in body.cert or 'PRIVATE KEY-----' not in body.key:
        raise HTTPException(422, 'PEM certificate and private key expected')
    auth.reauth(user, body, request)             # certificat d'un autre : il pourrait lire le mot de passe d'un administrateur
    r = m.appeler('certificat_reprendre', certificat=body.cert.strip() + '\n', cle=body.key.strip() + '\n')
    store.audit(user, 'system.tls.import', {}, ip(request))
    return {'imported': True, 'restart': bool(r.get('change'))}


RACINE = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))       # sources complètes : /usr/lib/kassette dans l'image
LICENCE = os.path.join(RACINE, 'LICENSE')
SOURCES = ('kassette', 'appliance', 'docs', 'tools', 'tests', 'LICENSE', 'README.md', 'README.fr.md', 'CHANGELOG.md', 'VERSION', 'COMMIT')
IMAGE = os.path.join(RACINE, 'appliance.json')             # écrit dans l'image à la construction


DEPOT = 'https://github.com/komavil/kassette'


def _ksocle_version() -> str:
    import ksocle
    return ksocle.__version__


@routes.get('/api/v1/about')
def about(request: Request):
    """À propos : accessible sans connexion (licence AGPL §13 : le code source est proposé à tout utilisateur)."""
    appliance = None
    try:
        import json
        with open(IMAGE) as f:
            appliance = json.load(f)
    except (OSError, ValueError):
        pass
    socle = request.app.state.socle
    # page À propos du socle, avec les champs de kassette (licence, code source livré, moteur)
    return {**socle.maj.a_propos(), 'aide': socle.aide,
            'name': 'kassette', 'version': __version__, 'appliance': appliance,
            'authors': 'Gregory Roche, Claude Code', 'license': 'AGPL-3.0-or-later', 'license_url': '/LICENSE',
            'source_url': f'/source/kassette-{__version__}.tar.gz',
            'repository_url': DEPOT, 'url_depot': DEPOT, 'url_releases': DEPOT + '/releases', 'url_licence': '/LICENSE',
            'ksocle': _ksocle_version(), 'immutable': socle.moteur.actif(),
            'engine': 'mhVTL (GPL-2.0), https://github.com/markh794/mhvtl — corresponding source: '
                      '/usr/share/kassette/sources/'}


@routes.get('/LICENSE')
def license_text():
    if not os.path.isfile(LICENCE):
        raise HTTPException(404, 'license file not found')
    return FileResponse(LICENCE, media_type='text/plain; charset=utf-8')


@routes.get('/source/kassette-{version}.tar.gz')
def source_archive(version: str):
    """Code source complet de la version en service (AGPL-3.0 §13), archivé à la demande."""
    import io
    import tarfile
    if version != __version__:
        raise HTTPException(404, 'version not available')
    buf = io.BytesIO()
    root = f'kassette-{__version__}'

    def keep(ti):
        return None if '__pycache__' in ti.name or ti.name.endswith('.pyc') else ti
    with tarfile.open(fileobj=buf, mode='w:gz') as tar:
        for n in SOURCES:
            if os.path.exists(os.path.join(RACINE, n)):
                tar.add(os.path.join(RACINE, n), arcname=f'{root}/{n}', filter=keep)
    return Response(buf.getvalue(), media_type='application/gzip',
                    headers={'Content-Disposition': f'attachment; filename="{root}.tar.gz"'})


@routes.get('/api/v1/health')
def health(request: Request):
    """Santé (sans connexion) : base et fichiers lisibles, tâches de fond vivantes. Le moteur des bandes a son propre contrôle
    (kassette_socle/bandes.py)."""
    e = request.app.state
    return sante.reponse({'version': __version__}, (lambda: e.socle.stock.reglage('sante'), store.load_config, store.load_secrets),
                         getattr(e, 'taches', ()), getattr(e, 'fils', ()), e.socle.garde)


# ---------------------------------------------------------------- interface

@routes.get('/static/ports-view.js')
def ports_view():
    """Composant Ports commun : fichier de ksocle (bibliothèque commune figée dans kassette/_vendor)."""
    import ksocle
    return FileResponse(os.path.join(ksocle.chemin_web(), 'ports-view.js'), media_type='text/javascript')


@routes.get('/static/{dossier}/{nom}')
def socle_web(dossier: str, nom: str):
    """Coquille (web/socle/) et charte (web/charte/charte.css) communes de ksocle, servies telles quelles."""
    import ksocle
    base = os.path.join(ksocle.chemin_web(), dossier)
    type_ = {'.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml'}.get(os.path.splitext(nom)[1])
    servis = {'socle': lambda: os.listdir(base), 'charte': lambda: ['charte.css']}.get(dossier)
    if type_ is None or servis is None or nom not in servis():
        return Response(status_code=404)
    return FileResponse(os.path.join(base, nom), media_type=type_)


@routes.get('/')
def index():
    return FileResponse(os.path.join(STATIC, 'index.html'), headers={'Cache-Control': 'no-cache'})


@routes.get('/favicon.svg')
def favicon():
    return FileResponse(os.path.join(STATIC, 'favicon.svg'))


# ---------------------------------------------------------------- service
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; "
       "base-uri 'none'")


ANNONCES = [(re.compile(m), n) for m, n in (
    (r'/api/v1/libraries(/.*)?|/api/v1/config/file/apply', 'cartouches'),
    (r'/api/v1/appbackup/upload', 'envoi'),
    (r'/api/v1/(system/tls|settings)', 'systeme'))]


class Annonces:
    """Requête qui change les cartouches, un réglage du système ou envoie un fichier : travail annoncé avant le premier octet lu, retiré une
    fois la réponse rendue ; refusée tout de suite pendant une mise en service. Sauvegarde et restauration : appbackup_svc."""

    def __init__(self, suite):
        self.suite = suite

    async def __call__(self, scope, receive, send):
        nom = None
        if scope['type'] == 'http' and scope['method'] not in ('GET', 'HEAD', 'OPTIONS'):
            nom = next((n for m, n in ANNONCES if m.fullmatch(scope['path'])), None)
        qui = (scope.get('state') or {}).get('identite')
        if nom is None or qui is None or auth.RANK.get(qui.role, 0) < auth.RANK['operator']:       # la route refusera elle-même
            return await self.suite(scope, receive, send)
        try:
            fermer = travaux.ouvrir(nom, seul=scope['path'] == '/api/v1/system/tls')      # certificat : service relancé
        except Refus as e:
            r = Request(scope)
            return await (await _refus(r, e))(scope, receive, send)
        try:
            await self.suite(scope, receive, send)
        finally:
            fermer()


def creer() -> FastAPI:
    """Service : administration commune ouverte sur store.DIR (accès comparés à la copie du disque système avant toute
    connexion), routes de kassette, page Système immuable, puis routes du socle."""
    socle = Administration()
    api = FastAPI(title='kassette', version=__version__, docs_url=None, redoc_url=None, openapi_url='/api/v1/openapi.json',
                  lifespan=_vie)
    api.state.socle = socle
    installer_cache(api, prefixes=('/static/',), pages=('/',))
    for exc, f in ERREURS.items():
        api.add_exception_handler(exc, f)
    api.include_router(routes)
    api.include_router(appbackup_routes.router)
    api.mount('/static', StaticFiles(directory=STATIC), name='static')
    installer_immuable(api, socle, 'kassette')
    api.add_middleware(Annonces)             # sous la garde du socle : la personne et son rôle sont connus
    socle.installer(api)
    api.add_exception_handler(Refus, _refus)

    @api.middleware('http')
    async def entetes(request: Request, call_next):
        resp = await call_next(request)
        resp.headers['Content-Security-Policy'] = CSP
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        resp.headers['Referrer-Policy'] = 'no-referrer'
        resp.headers['Strict-Transport-Security'] = 'max-age=31536000'
        if request.url.path.startswith('/api/'):
            resp.headers['Cache-Control'] = 'no-store'
        return resp
    return api


@contextlib.asynccontextmanager
async def _vie(api: FastAPI):
    socle, taches = api.state.socle, []
    travaux.demarrer(Path(store.DIR), 'kassette')
    enregistreur = listes.Enregistreur(socle.moteur)
    fil = await asyncio.to_thread(enregistreur.demarrer)      # configuration signée : comparée, jamais écrite au démarrage
    api.state.fils = [fil] if fil is not None else []
    if os.environ.get('KASSETTE_SCHEDULER', '1') == '1':
        socle.journaux.demarrer()
        api.state.fils.append(appbackup_svc.scheduler())
        api.state.taches = taches = [asyncio.create_task(sante.relancee(b)) for b in (
            socle.alertes.boucle, socle.securite.boucle, socle.coupure.boucle)]
    try:
        yield
    finally:
        for t in taches:
            t.cancel()
        enregistreur.arreter()
        socle.fermer()
