"""Sauvegarde de l'application, partie root du moteur : copie des fichiers de mhVTL et, en option, des données des
cartouches vers le dossier de travail préparé par l'API ; remise en place à la restauration.

L'API (utilisateur kassette) prépare le contenu du fichier .kbak dans un dossier de /var/lib/kassette/data/appbackup ;
le moteur n'y lit et n'y écrit que sous ce dossier (chemin résolu, sans lien symbolique), et les fichiers qu'il y
dépose appartiennent à l'utilisateur kassette (mode 0600) pour être archivés par l'API.

Contenu ajouté par le moteur :
  mhvtl/<fichier>                 device.conf, mhvtl.conf, fabrics.conf, library_contents.<id>[.persist] de /etc/mhvtl
                                  (copie de contrôle : la restauration les régénère depuis la configuration) ;
  cartridges/<id>/<code-barres>/… données des cartouches (option « inclure les données des cartouches »).
"""
from __future__ import annotations

import os
import pwd
import re
import shutil
import stat

from ..model import BARCODE_RE, Config
from . import ops
from .ops import OpError, run

BASE = os.environ.get('KASSETTE_APPBACKUP_DIR', '/var/lib/kassette/data/appbackup')
MHVTL_RE = re.compile(r'^(device\.conf|mhvtl\.conf|fabrics\.conf|library_contents\.[1-9]0(\.persist)?)$')


def _owner() -> tuple[int, int]:
    try:
        p = pwd.getpwnam('kassette')
        return p.pw_uid, p.pw_gid
    except KeyError:              # essais hors appliance
        return os.getuid(), os.getgid()


def _dossier(dossier: str) -> str:
    """Dossier de travail : sous BASE, existant, sans lien symbolique sur le chemin."""
    if not isinstance(dossier, str) or '\0' in dossier:
        raise OpError('invalid work folder')
    base = os.path.realpath(BASE)
    reel = os.path.realpath(dossier)
    if reel != os.path.abspath(dossier) or not reel.startswith(base + os.sep) or not os.path.isdir(reel):
        raise OpError('invalid work folder')
    return reel


def _dossiers_surs(racine: str, chemin: str):
    """Crée les dossiers de chemin (sous racine) en refusant tout lien symbolique : le dossier de travail appartient à
    l'utilisateur kassette, le moteur root ne doit jamais écrire au travers d'un lien qu'il y aurait posé."""
    rel = os.path.relpath(chemin, racine)
    if rel.startswith('..'):
        raise OpError('invalid work folder')
    cur = racine
    for part in [] if rel == '.' else rel.split(os.sep):
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            os.mkdir(cur, 0o700)
            continue
        if not stat.S_ISDIR(st.st_mode):
            raise OpError('invalid work folder: link or file in the path')


def _copier_fd(fs: int, dst: str, mode: int, uid: int | None, gid: int | None) -> int:
    """Copie depuis un descripteur ouvert vers dst créé exclusivement (O_EXCL | O_NOFOLLOW) ; droits posés sur le
    descripteur."""
    try:
        if not stat.S_ISDIR(os.lstat(dst).st_mode):
            os.unlink(dst)
    except FileNotFoundError:
        pass
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    n = 0
    try:
        while True:
            b = os.read(fs, 1 << 20)
            if not b:
                break
            os.write(fd, b)
            n += len(b)
        os.fchmod(fd, mode)
        if uid is not None:
            os.fchown(fd, uid, gid)
    finally:
        os.close(fd)
    return n


def _copier(src: str, dst: str, uid: int, gid: int, racine: str) -> int:
    _dossiers_surs(racine, os.path.dirname(dst))
    fs = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        return _copier_fd(fs, dst, 0o600, uid, gid)
    finally:
        os.close(fs)


def _chown_arbre(racine: str, uid: int, gid: int):
    for r, ds, fs in os.walk(racine):
        os.chown(r, uid, gid)
        for n in ds + fs:
            os.chown(os.path.join(r, n), uid, gid, follow_symlinks=False)


def appbackup_export(dossier: str, cartridges: bool = False, libraries: list[int] | None = None) -> dict:
    """Copie /etc/mhvtl (fichiers de kassette) et, si cartridges, les cartouches des bibliothèques données."""
    d = _dossier(dossier)
    uid, gid = _owner()
    rep = {'mhvtl': [], 'cartridges': 0, 'cartridge_bytes': 0}
    if os.path.isdir(ops.ETC):
        for n in sorted(os.listdir(ops.ETC)):
            p = os.path.join(ops.ETC, n)
            if MHVTL_RE.fullmatch(n) and os.path.isfile(p) and not os.path.islink(p):
                _copier(p, os.path.join(d, 'mhvtl', n), uid, gid, d)
                rep['mhvtl'].append(n)
    if cartridges:
        for lid in sorted({int(x) for x in (libraries or [])}):
            if not 10 <= lid <= 90 or lid % 10:
                raise OpError('identifier out of bounds')
            src = os.path.join(ops.HOME, str(lid))
            if not os.path.isdir(src):
                continue
            for bc in sorted(os.listdir(src)):
                pb = os.path.join(src, bc)
                if not re.fullmatch(BARCODE_RE, bc) or not os.path.isdir(pb) or os.path.islink(pb):
                    continue
                for n in sorted(os.listdir(pb)):
                    pf = os.path.join(pb, n)
                    if os.path.isfile(pf) and not os.path.islink(pf):
                        rep['cartridge_bytes'] += _copier(pf, os.path.join(d, 'cartridges', str(lid), bc, n), uid, gid, d)
                rep['cartridges'] += 1
        if os.path.isdir(os.path.join(d, 'cartridges')):
            _chown_arbre(os.path.join(d, 'cartridges'), uid, gid)
    _chown_arbre(d, uid, gid)
    return rep


def _cartouches_restaurees(d: str, cfg: Config) -> dict:
    """Remet les cartouches présentes dans la sauvegarde (données comprises) à leur place."""
    src = os.path.join(d, 'cartridges')
    rep = {'cartridges': 0, 'cartridge_bytes': 0}
    if not os.path.isdir(src):
        return rep
    ids = {lib.id for lib in cfg.libraries}
    for n in sorted(os.listdir(src)):
        if not n.isdigit() or int(n) not in ids:
            continue
        for bc in sorted(os.listdir(os.path.join(src, n))):
            pb = os.path.join(src, n, bc)
            if not re.fullmatch(BARCODE_RE, bc) or not os.path.isdir(pb) or os.path.islink(pb):
                continue
            cible = ops._sans_lien(os.path.join(ops.HOME, n, bc))
            os.makedirs(os.path.dirname(cible), mode=0o755, exist_ok=True)
            if os.path.isdir(cible):
                shutil.rmtree(cible)
            os.makedirs(cible, mode=0o755)
            # dossier source ouvert sans suivre de lien, fichiers lus par rapport à ce descripteur : un échange du
            # dossier contre un lien pendant la copie (dossier de travail de l'utilisateur kassette) est sans effet
            try:
                dfd = os.open(pb, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            except OSError:
                continue
            try:
                for f in sorted(os.listdir(dfd)):
                    try:
                        fs = os.open(f, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dfd)
                    except OSError:
                        continue
                    try:
                        if not stat.S_ISREG(os.fstat(fs).st_mode):
                            continue
                        rep['cartridge_bytes'] += _copier_fd(fs, os.path.join(cible, f), 0o644,
                                                             0 if os.geteuid() == 0 else None, 0)
                    finally:
                        os.close(fs)
            finally:
                os.close(dfd)
            rep['cartridges'] += 1
    return rep


def appbackup_restore(dossier: str | None, config: dict, chap: dict) -> dict:
    """Restauration de la bandothèque : services mhVTL arrêtés, cartouches de la sauvegarde remises (si elle porte
    leurs données), fichiers de mhVTL régénérés depuis la configuration restaurée (état enregistré .persist retiré :
    les emplacements de la configuration font foi), cartouches absentes créées vides avec leur code-barres, puis
    bibliothèques et export iSCSI redémarrés (mêmes numéros de série, IQN et secrets CHAP)."""
    cfg = ops._cfg(config)
    d = _dossier(dossier) if dossier else None
    run(['systemctl', 'stop', 'mhvtl-fabrics.service'], timeout=180, check=False)
    run(['systemctl', 'stop', 'mhvtl.target'], timeout=180, check=False)
    rep = _cartouches_restaurees(d, cfg) if d else {'cartridges': 0, 'cartridge_bytes': 0}
    # fichiers actuels écartés : apply() réécrit tout et voit chaque bibliothèque comme modifiée
    if os.path.isdir(ops.ETC):
        for n in os.listdir(ops.ETC):
            if n.startswith('library_contents.') or n == 'device.conf':
                os.unlink(os.path.join(ops.ETC, n))
    ops._write(os.path.join(ops.ETC, 'device.conf'), 'VERSION: 5\n\n')
    rep['apply'] = ops.apply(cfg.model_dump(mode='json'), chap, force=True, start=True)
    rep['running'] = ops.ensure_running()
    return rep

