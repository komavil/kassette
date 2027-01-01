# SPDX-License-Identifier: AGPL-3.0-or-later
"""Certificat HTTPS et extinction de la machine, demandés par l'interface et faits par root."""
from __future__ import annotations

import os

from ksocle.appliance import moteur as m

PEM_MAX = 100_000
ACTIONS = ('certificat_reprendre', 'certificat_refaire', 'eteindre')


def _openssl(cmd: list[str], entree: str) -> str:
    p = m._run(['openssl', *cmd], 20, entree)
    if p.returncode or not p.stdout:
        raise m.Refus('certificat ou clé illisible')
    return p.stdout


def _servir() -> None:
    """Bannière à la nouvelle empreinte, service relancé pour présenter le nouveau certificat."""
    m.banniere()
    if os.environ.get('SOCLE_APPLI_ACTIF') != '1':
        m._run(['systemctl', 'try-restart', '--no-block', m.SERVICE], 60)


def certificat_reprendre(a: dict) -> dict:
    """Certificat importé dans l'interface ou remis par une sauvegarde : clé contrôlée, écrits par root."""
    crt, cle = a.get('certificat'), a.get('cle')
    if not all(isinstance(x, str) and 0 < len(x) <= PEM_MAX for x in (crt, cle)):
        raise ValueError('certificat et clé PEM attendus')
    if _openssl(['x509', '-pubkey', '-noout'], crt) != _openssl(['pkey', '-pubout'], cle):
        raise m.Refus('la clé ne correspond pas au certificat')
    change = m.ecrire_sur(f'{m.TLS}/key.pem', cle, 0o640, m.GID)
    change |= m.ecrire_sur(f'{m.TLS}/cert.pem', crt, 0o644, m.GID)
    if change:
        m.journal('certificat HTTPS remplacé')
        _servir()
    return {'change': change}


def certificat_refaire(a: dict, confirmer) -> dict:
    """Nouveau certificat autosigné, au nom et à l'adresse de la machine. L'ancien n'est retiré qu'une fois le nouveau écrit."""
    from ksocle.appliance import cycle
    confirmer(a, 'certificat autosigné')
    i = m.FORMAT.identite(cycle.courante())
    adresse = (m.lire_json_sans_lien(m.ETAT) or {}).get('adresse')
    hn, dom = i['hostname'], i.get('domaine') or ''
    avant = {n: m.lire_sans_lien(f'{m.TLS}/{n}', 1 << 20) for n in ('cert.pem', 'key.pem')}
    for n, v in avant.items():
        if v is not None:
            os.unlink(f'{m.TLS}/{n}')
    try:
        m.certificat([x for x in (adresse, hn, f'{hn}.{dom}' if dom else '') if x])
    except Exception:
        for n, v in avant.items():
            if v is not None:
                m.ecrire_sur(f'{m.TLS}/{n}', v.decode('ascii', 'replace'), 0o640 if n == 'key.pem' else 0o644, m.GID)
        raise
    m.journal('certificat HTTPS autosigné refait')
    _servir()
    return {'change': True}


def eteindre(a: dict, confirmer) -> dict:
    """Machine éteinte après confirmation ; ce qui est en cours n'est interrompu que si la personne le demande."""
    confirmer(a, 'extinction')
    en_cours = m.operations_en_cours()
    if en_cours and a.get('forcer') is not True:
        raise m.Refus(f'{", ".join(en_cours)} : l\'extinction l\'interromprait (à confirmer)')
    m.journal(f'extinction demandée par {m._auteur(a.get("auteur"))}')
    if os.environ.get('SOCLE_APPLI_ACTIF') != '1':
        m._run(['systemctl', 'poweroff', '--no-block'], 30)
    return {'extinction': True}


def op(action: str, a: dict, confirmer):
    if action == 'certificat_reprendre':
        return certificat_reprendre(a)
    if action == 'certificat_refaire':
        return certificat_refaire(a, confirmer)
    if action == 'eteindre':
        return eteindre(a, confirmer)
    return None
