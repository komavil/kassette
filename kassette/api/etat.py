# SPDX-License-Identifier: AGPL-3.0-or-later
"""Problèmes en cours de l'appliance (page Alertes, e-mails) et certificat HTTPS."""
from __future__ import annotations

import os
import time

from . import agent, appbackup_svc, store

DISQUE = '/var/lib/kassette'
TLS = f'{DISQUE}/tls'            # certificat posé par root (ksocle.appliance)


def problemes(socle) -> list[dict]:
    """[{id, level (error | warning | info), fr, en}] : démons des bibliothèques, export iSCSI, espace des cartouches, système
    immuable, sauvegarde, chaîne d'audit, certificat."""
    out = []
    cfg = store.load_config()
    try:
        st = agent.call('status', libraries=[{'id': l.id, 'serial': l.serial} for l in cfg.libraries], timeout=60)
        units = st.get('units', {})
        for lib in cfg.libraries:
            names = [f'vtllibrary@{lib.id}.service'] + [f'vtltape@{lib.id + n}.service' for n in range(1, lib.drives + 1)]
            down = [u for u in names if units.get(u) != 'running']
            if down:
                out.append({'id': f'lib-{lib.id}', 'level': 'error',
                            'fr': f'Bibliothèque {lib.name} : {len(down)} démon(s) arrêté(s) ({", ".join(down)})',
                            'en': f'Library {lib.name}: {len(down)} daemon(s) stopped ({", ".join(down)})'})
        if cfg.libraries and units.get('mhvtl-fabrics.service') not in ('running', 'exited', None):
            out.append({'id': 'fabrics', 'level': 'error', 'fr': 'Export iSCSI (mhvtl-fabrics) arrêté',
                        'en': 'iSCSI export (mhvtl-fabrics) stopped'})
    except agent.AgentError as e:
        out.append({'id': 'agent', 'level': 'error', 'fr': f'Moteur kassette-agent injoignable : {e}',
                    'en': f'kassette-agent engine unreachable: {e}'})
    try:
        s = os.statvfs(os.path.join(DISQUE, 'cartridges'))
        free = s.f_bavail / s.f_blocks if s.f_blocks else 1
        if free < 0.10:
            out.append({'id': 'disk', 'level': 'warning',
                        'fr': f'Espace des cartouches : {free:.0%} libre', 'en': f'Cartridge storage: {free:.0%} free'})
    except OSError:
        pass
    for code, a in sorted(socle.alertes_systeme().items()):
        fr, en = str(a.get('message') or ''), str(a.get('message_en') or a.get('message') or '')
        titre = str(a.get('titre') or code)
        out.append({'id': f'socle-{code}', 'level': 'error' if a.get('niveau') == 'danger' else 'warning',
                    'fr': f'{titre} : {fr}'[:600], 'en': f'{a.get("titre_en") or titre}: {en}'[:600]})
    pb = appbackup_svc.problem()
    if pb:
        out.append(pb)
    if not socle.audit.verifier()['ok']:
        out.append({'id': 'audit', 'level': 'error', 'fr': "Chaîne du journal d'audit rompue",
                    'en': 'Audit log chain broken'})
    days = cert_days_left()
    if days is not None and days < 30:
        out.append({'id': 'cert', 'level': 'warning', 'fr': f'Certificat HTTPS : expire dans {days} j',
                    'en': f'HTTPS certificate: expires in {days} d'})
    return out


def cert_days_left() -> int | None:
    try:
        from cryptography import x509
        with open(os.path.join(TLS, 'cert.pem'), 'rb') as f:
            c = x509.load_pem_x509_certificate(f.read())
        return int((c.not_valid_after_utc.timestamp() - time.time()) // 86400)
    except (OSError, ValueError):
        return None
