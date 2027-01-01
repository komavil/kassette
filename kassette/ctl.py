# SPDX-License-Identifier: AGPL-3.0-or-later
"""Commandes lancées par le moteur root de l'appliance (ksocle.appliance) sous le compte du service : secours de l'administration
(ksocle.admin.ctl), et celles de kassette, qui rendent une ligne JSON :

  listes            bibliothèques et export iSCSI en place, sans secret
  listes-remettre   ceux d'une version signée (entrée standard) remis en service
  config-initiale   fichier kassette-config donné au déploiement (entrée standard)"""
from __future__ import annotations

import os
import sys

from . import __version__

DONNEES = '/var/lib/kassette/data'


def main(argv: list[str]) -> int:
    if argv[:1] in (['listes'], ['listes-remettre'], ['config-initiale']):
        os.umask(0o077)
        from . import configfile, listes
        from .api import agent, store
        try:
            return listes.commande(argv[0])
        except (agent.AgentError, configfile.ConfigFileError, store.FichierAbime, ValueError, OSError) as e:
            print(f'{argv[0]} : {str(e)[:300]}', file=sys.stderr)
            return 1
    from ksocle.admin.ctl import secours
    return secours('kassette', '', base='kassette.sqlite', donnees=os.environ.get('KASSETTE_STATE', DONNEES), argv=argv, version=__version__,
                   ouvrir=destination_configuration)


def destination_configuration():
    """Destination de la sauvegarde de l'application, pour la copie de la configuration signée ; réglages illisibles : OSError."""
    from .api import appbackup_svc
    r = appbackup_svc.settings(strict=True)
    return appbackup_svc.destination(r) if r['destination'].get('hote') else None


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
