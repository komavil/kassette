# SPDX-License-Identifier: AGPL-3.0-or-later
"""Module du service (`uvicorn kassette.main:app`, unité commune de ksocle.appliance)."""
from .api.main import creer

app = creer()
socle = app.state.socle          # administration commune ouverte par ce service
