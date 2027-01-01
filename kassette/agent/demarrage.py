# SPDX-License-Identifier: AGPL-3.0-or-later
"""Au démarrage de la machine (root), avant le moteur des bandes.

python3 -m kassette.agent.demarrage                    fichiers de mhVTL refaits depuis les données du service (unité
                                                       kassette-bandotheque, avant mhVTL). Entrée standard : bibliothèques et export de la
                                                       version signée, ou null. Les données peuvent avoir été modifiées hors de
                                                       l'interface : elles n'ouvrent jamais une cartouche à un client que la version
                                                       signée ne nomme pas.
python3 -m kassette.agent.demarrage bibliotheques      démons des bibliothèques démarrés, puis export iSCSI (unité
                                                       kassette-libraries, après mhVTL)."""
from __future__ import annotations

import json
import os
import sys

from ..api import store
from ..model import Config, Iscsi, Library, Secrets
from . import ops


def _dire(texte: str) -> None:
    print(f'kassette : {texte}', file=sys.stderr, flush=True)


def limiter(cfg: Config, sec: Secrets, permis: dict | None) -> Config:
    """Configuration du service, export ramené à la version signée : initiateurs, mode démo, réseaux et portails signés ; une bibliothèque
    qui n'y est pas n'est exportée à personne, ni un initiateur dont le secret CHAP manque (jamais d'accès sans lui)."""
    signees = {}
    if permis is not None:
        cfg.iscsi = Iscsi.model_validate(permis['iscsi'])
        signees = {x['id']: Library.model_validate(x) for x in permis['libraries']}
    for lib in cfg.libraries:
        s = signees.get(lib.id)
        lib.initiators, lib.demo_mode = (s.initiators, s.demo_mode) if s else ([], False)
        manque = [i.iqn for i in lib.initiators if i.chap_user and f'{lib.id}/{i.iqn}' not in sec.chap]
        if manque:
            _dire(f'bibliothèque {lib.name} : secret CHAP absent, fermée à {", ".join(manque)}')
            lib.initiators = [i for i in lib.initiators if i.iqn not in manque]
    return Config.model_validate(cfg.model_dump())


def bandotheque(permis: dict | None) -> int:
    os.makedirs(ops.ETC, mode=0o755, exist_ok=True)
    os.makedirs(ops.HOME, mode=0o755, exist_ok=True)
    if permis is None:
        _dire('aucune configuration signée valable : export iSCSI fermé')
    try:
        cfg = store.load_config()
    except store.FichierAbime as e:
        # bibliothèques laissées telles que mhVTL les connaît, rien d'exporté
        _dire(f'{e} : export iSCSI fermé')
        ops._write(os.path.join(ops.ETC, 'fabrics.conf'), ops.mhvtl.fabrics_conf(Config(), {}), 0o600)
        ops._write_mhvtl_conf()
        return 0
    try:
        sec = store.load_secrets()
    except store.FichierAbime as e:
        _dire(f'{e} : bibliothèques protégées par CHAP fermées')
        sec = Secrets()
    cfg = limiter(cfg, sec, permis)
    utiles = {f'{lib.id}/{i.iqn}' for lib in cfg.libraries for i in lib.initiators if i.chap_user}
    r = ops.apply(cfg.model_dump(mode='json'), {k: v for k, v in sec.chap.items() if k in utiles}, start=False)
    _dire(f'{len(cfg.libraries)} bibliothèque(s), {len(r["media_created"])} cartouche(s) créée(s)')
    return 0


def main(argv: list[str]) -> int:
    try:
        if argv == ['bibliotheques']:
            _dire(json.dumps(ops.ensure_running(), ensure_ascii=False))
            return 0
        if argv:
            _dire('commande inconnue')
            return 2
        return bandotheque(json.loads(sys.stdin.read(4 << 20)))
    except (ops.OpError, ValueError, KeyError, TypeError, OSError) as e:
        _dire(f'{type(e).__name__} : {str(e)[:500]}')
        return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
