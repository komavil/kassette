# SPDX-License-Identifier: AGPL-3.0-or-later
"""Identité de la requête, lue de l'administration commune (ksocle.admin) : personne connectée ou jeton d'API, rôle minimum
d'une route, preuve d'identité redemandée avant une action sensible.

Rôles : reader (Lecture), operator (Opérateur), admin (Administrateur) ; chaque niveau inclut le précédent.
"""
from __future__ import annotations

from fastapi import HTTPException, Request
from pydantic import BaseModel, Field

from . import store

ROLES = ('reader', 'operator', 'admin')
RANK = {r: i for i, r in enumerate(ROLES, 1)}
JETON_REFUSE = 'API tokens are not accepted for this action: sign in to the interface'


class User(str):
    """Une chaîne : l'identifiant, utilisé tel quel comme acteur du journal d'audit (« token:nom » pour un jeton)."""
    role: str
    method: str                # local, oidc, ad, token
    identite: object

    def __new__(cls, identite):
        jeton = identite.methode == 'jeton'
        u = super().__new__(cls, 'token:' + identite.utilisateur.split(':', 1)[-1] if jeton else identite.utilisateur)
        u.role, u.method, u.identite = identite.role, 'token' if jeton else identite.methode, identite
        return u


class Reauth(BaseModel):
    """Preuve d'identité d'une action sensible, saisie dans le dialogue commun : mot de passe du compte ou code TOTP. Compte OIDC :
    nouvelle connexion faite dans ce dialogue."""
    reauth_password: str | None = Field(None, max_length=1024)


def kerr(status: int, key: str, **params) -> HTTPException:
    """Erreur portant un message commun (kassette/messages.py, MSG) : l'interface le traduit par sa clé."""
    return HTTPException(status, {'key': key, 'params': params})


def ip(request: Request) -> str:
    return request.client.host if request.client else '?'


def current(request: Request) -> User:
    i = getattr(request.state, 'identite', None)
    if i is None:
        raise kerr(401, 'auth.session')
    return User(i)


def exiger(u: User, role: str) -> User:
    if RANK.get(u.role, 0) < RANK[role]:
        raise kerr(403, 'acces.role', role=role)
    return u


def need(role: str):
    """Dépendance FastAPI : session (ou jeton) avec au moins ce rôle."""
    def dep(request: Request) -> User:
        return exiger(current(request), role)
    dep.__name__ = f'need_{role}'
    return dep


def refuser_jeton(user: User, request: Request):
    if user.method == 'token':
        store.audit(user, 'auth.reauth.failed', {'method': 'token'}, ip(request))
        raise HTTPException(403, JETON_REFUSE)


def reauth(user: User, preuve, request: Request) -> None:
    """Action sensible : preuve redemandée par le socle, selon la façon dont la personne s'est connectée ; jeton d'API toujours refusé.
    `preuve` : Reauth, ou la valeur saisie."""
    refuser_jeton(user, request)
    if isinstance(preuve, Reauth):
        preuve = preuve.reauth_password
    request.app.state.socle.acces.reauth(user.identite, str(preuve or ''), request.cookies, ip(request))
