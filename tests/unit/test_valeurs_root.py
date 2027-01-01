# SPDX-License-Identifier: AGPL-3.0-or-later
"""Moteur root face à un service compromis : une valeur recopiée dans un fichier de configuration n'y ajoute pas de ligne ; un lien
posé dans le dossier d'état, qui appartient au service, n'est jamais suivi."""
import pytest

from kassette.agent import appbackup, ops
from kassette.model import Config, Iscsi, Library

ZONE = 'fe80::1%x\n    up touch /tmp/intrus'


@pytest.mark.parametrize('champ', [
    lambda v: Iscsi(portals=[v]), lambda v: Iscsi(allowed_networks=[v]),
    lambda v: Iscsi(portals=[f'192.0.2.1:{v}'])])
@pytest.mark.parametrize('v', [ZONE, 'fe80::1%a b', '192.0.2.1\n', '192.0.2.1\nDNS=192.0.2.66', 'fe80::%x\n Demo mode: yes\n/64', '٣٢٦٠'])
def test_adresse_sur_une_ligne(champ, v):
    with pytest.raises(ValueError):
        champ(v)


def test_adresses_acceptees():
    Iscsi(portals=['192.0.2.1:3260', '192.0.2.1', '2001:db8::1'], allowed_networks=['192.0.2.0/24', '2001:db8::/32'])


@pytest.mark.parametrize('chap', [{'10/iqn.2024-01.lab.exemple:a': 'secret-exemple\n Demo mode: yes'}, {'10/x': 5}, 'x', None])
def test_secret_chap_sur_une_ligne(chap):
    with pytest.raises(ops.OpError) as e:
        ops.apply(Config().model_dump(mode='json'), chap)
    assert 'secret-exemple' not in str(e.value)


@pytest.mark.parametrize('niveau', ['', '10'])
def test_cartouches_jamais_au_travers_d_un_lien(tmp_path, monkeypatch, niveau):
    cible, home, etc = tmp_path / 'cible', tmp_path / 'etat' / 'cartridges', tmp_path / 'etc'
    (cible / '10' / 'KAS001L9').mkdir(parents=True)
    (cible / 'KAS001L9').mkdir()
    home.parent.mkdir()
    etc.mkdir()
    if niveau:
        home.mkdir()
        (home / '10').symlink_to(cible)
    else:
        home.symlink_to(cible)
    monkeypatch.setattr(ops, 'HOME', str(home))
    monkeypatch.setattr(ops, 'ETC', str(etc))
    monkeypatch.setattr(ops, 'run', lambda *a, **k: pytest.fail('commande lancée'))
    src = tmp_path / 'travail' / 'cartridges' / '10' / 'KAS001L9'
    src.mkdir(parents=True)
    (src / 'data').write_text('intrus')
    lib = Library(id=10, name='exemple')
    for f in (lambda: ops.media_delete(10, 'KAS001L9'), lambda: ops.library_purge(10), lambda: ops._ensure_media(lib, [('KAS002L9', 'data')]),
              lambda: appbackup._cartouches_restaurees(str(tmp_path / 'travail'), Config(libraries=[lib]))):
        with pytest.raises(ops.OpError, match='link refused'):
            f()
    assert (cible / '10' / 'KAS001L9').is_dir() and (cible / 'KAS001L9').is_dir()
