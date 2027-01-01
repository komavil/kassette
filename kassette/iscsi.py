# SPDX-License-Identifier: AGPL-3.0-or-later
"""Export iSCSI pendant la mise en service d'une mise à jour (root) : qui se sert des bandes, et depuis quand plus rien ne bouge.

Une session iSCSI peut rester ouverte des mois chez un client qui n'écrit rien : elle ne dit pas si une bande sert. Ce module
regarde donc ce qui bouge :
  - fichiers des cartouches chargées dans un lecteur : mhVTL écrit chaque bloc dans le fichier de la cartouche au moment où il
    le reçoit, une écriture se voit donc tout de suite, si petite soit-elle ;
  - inventaire de la bibliothèque : une cartouche déplacée par le robot, la porte ou un lecteur ;
  - octets échangés par la cible (compteurs du noyau, en Mio) : une lecture. Sous LU_MIN Mio en 5 minutes, ce sont les
    questions d'un client qui surveille ses lecteurs, pas une restauration.
Rien de tout cela pendant CALME : plus personne ne se sert des bandes, la session ne retient plus la mise en service.

Un client peut se remettre à écrire juste après ce constat. Avant de couper quoi que ce soit, geler() retient donc tous les
paquets iSCSI à l'entrée de la machine, puis l'activité est relue : rien n'a bougé = aucune écriture n'est en cours et aucune
ne peut commencer ; quelque chose a bougé = le gel est levé dans les secondes, TCP renvoie les paquets retenus et rien n'est
perdu. Le gel est une table nftables à part, dont le port est effacé par le noyau lui-même après REFUS_MAX : il ne
survit ni à un redémarrage, ni à une panne de ce qui devait le lever."""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import subprocess
import time

CIBLES = '/sys/kernel/config/target/iscsi'
TABLE = 'kassette_pause'
PORT = 3260
REFUS_MAX = 3600                      # secondes ; comme la pause du moteur commun (ksocle.appliance.voie.PAUSE_MAX)
CALME = 4 * 3600                      # un logiciel de sauvegarde garde une bande chargée entre deux travaux : bien plus court
VIF = 900                             # activité si récente qu'elle est dite « en cours »
LU_MIN, LU_FENETRE = 16, 300          # Mio, secondes
VERROU_MAX = 30                       # secondes


def _horloge() -> float:
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def _run_dir() -> str:
    return os.environ.get('KASSETTE_RUN', '/run/kassette-agent')


# ================================================================================================ activité
def _octets() -> int:
    """Mio échangés depuis le démarrage des cibles, tous lecteurs et robots confondus."""
    total = 0
    for iqn in os.listdir(CIBLES):
        if not iqn.startswith('iqn.'):
            continue
        for tpg in os.listdir(os.path.join(CIBLES, iqn)):
            luns = os.path.join(CIBLES, iqn, tpg, 'lun')
            if not tpg.startswith('tpgt_') or not os.path.isdir(luns):
                continue
            for lun in os.listdir(luns):
                for n in ('read_mbytes', 'write_mbytes'):
                    with open(os.path.join(luns, lun, 'statistics', 'scsi_tgt_port', n), encoding='ascii') as f:
                        total += int(f.read().strip() or 0)
    return total


def _bibliotheques() -> list[tuple[int, str]]:
    from .api import store
    return [(l.id, l.serial) for l in store.load_config().libraries]


def _fichiers(dossier: str) -> list:
    """(nom, taille, date) des fichiers d'une cartouche ; dossier du service : aucun lien suivi."""
    try:
        fd = os.open(dossier, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return []
    try:
        return sorted((e.name, s.st_size, s.st_mtime_ns) for e in os.scandir(fd) for s in [e.stat(follow_symlinks=False)])
    finally:
        os.close(fd)


def _empreinte() -> str:
    """Change dès qu'une bande est écrite ou qu'une cartouche bouge."""
    from .agent import ops
    vu = []
    for lid, serie in _bibliotheques():
        inv = ops._library_status(lid, serie).get('inventory')        # sans le cache de l'interface
        dossier = os.path.join(ops.HOME, str(int(lid)))
        if inv:
            codes = sorted(d['barcode'] for d in inv['drives'] if d.get('full') and d.get('barcode'))
        else:                                                # inventaire illisible : toutes ses cartouches sont surveillées
            codes = sorted(os.listdir(dossier)) if os.path.isdir(dossier) else []
        vu.append([lid, inv, [[c, _fichiers(os.path.join(dossier, c))] for c in codes if re.fullmatch(r'[A-Z0-9]{1,16}', c)]])
    return hashlib.sha256(json.dumps(vu, sort_keys=True).encode()).hexdigest()


def _lire(p: str) -> dict:
    try:
        with open(p, encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _liste(p: str) -> list[str]:
    """Entrées d'un dossier du noyau ; retiré pendant la lecture (bibliothèque supprimée) : vide. Autre erreur : laissée passer."""
    try:
        return os.listdir(p)
    except (FileNotFoundError, NotADirectoryError):
        return []


def _texte(p: str) -> str:
    try:
        with open(p, encoding='utf-8', errors='replace') as f:
            return f.read()
    except (FileNotFoundError, NotADirectoryError):
        return ''


def sessions_iscsi() -> int:
    """Sessions iSCSI ouvertes sur les cibles LIO (configfs) ; 0 si LIO absent. OSError si illisible : jamais « aucune session »."""
    n = 0
    for iqn in _liste(CIBLES):
        if not iqn.startswith('iqn.'):
            continue
        for tpg in _liste(os.path.join(CIBLES, iqn)):
            d = os.path.join(CIBLES, iqn, tpg)
            # sessions sans ACL (mode démo, generate_node_acls=1) : listées dans dynamic_sessions
            n += len(_texte(os.path.join(d, 'dynamic_sessions')).split())
            for acl in _liste(os.path.join(d, 'acls')):
                info = _texte(os.path.join(d, 'acls', acl, 'info'))
                n += 'No active iSCSI Session' not in info and 'InitiatorName' in info
    return n


def _sessions() -> int:
    try:
        return sessions_iscsi()
    except OSError as e:
        print(f'iSCSI : sessions illisibles ({type(e).__name__} : {e}), tenues pour actives', flush=True)
        return -1


def _attendre(fd: int) -> None:
    """Un relevé attend une bibliothèque muette plusieurs minutes : celui qui le suit n'attend pas sans fin."""
    fin = time.monotonic() + VERROU_MAX
    while True:
        try:
            return fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if time.monotonic() >= fin:
                raise TimeoutError('tape activity check already running') from None
            time.sleep(0.2)


def releve(frais: bool = True) -> dict:
    """{'sessions': nombre, 'calme': secondes depuis la dernière activité vue}. Fait toutes les 5 minutes par le moteur, et à chaque
    question posée avant une bascule. Première fois qu'une session est vue, ou mesure impossible : activité à l'instant.
    `frais` à faux : ce que dit le dernier relevé, sans en refaire un ni attendre celui qui est en cours."""
    p, t = os.path.join(_run_dir(), 'iscsi.json'), _horloge()
    if not frais:
        n, d = _sessions(), _lire(p)
        try:
            calme = max(0.0, t - float(d['activite'])) if n > 0 else 0.0
        except (KeyError, TypeError, ValueError):
            calme = 0.0
        return {'sessions': abs(n), 'calme': calme if n else None}
    os.makedirs(_run_dir(), mode=0o755, exist_ok=True)
    v = os.open(os.path.join(_run_dir(), 'iscsi.verrou'), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        _attendre(v)
        n, t = _sessions(), _horloge()
        if not n:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(p)
            return {'sessions': 0, 'calme': None}
        d = _lire(p)
        try:
            avant = {k: float(d[k]) for k in ('activite', 'lu', 'lu_ts')} | {'empreinte': str(d['empreinte'])}
        except (KeyError, TypeError, ValueError):
            avant = None
        try:
            empreinte, lu = _empreinte(), _octets()
        except Exception as e:  # noqa: BLE001 - rien de mesurable : tenu pour actif
            print(f'iSCSI : activité illisible ({type(e).__name__} : {e}), session tenue pour active', flush=True)
            empreinte, lu, avant = '', 0, None
        if n < 0:
            avant = None
        neuf = {'activite': t, 'lu': lu, 'lu_ts': t, 'empreinte': empreinte, 'releve': t}
        if avant and empreinte == avant['empreinte'] and 0 <= lu - avant['lu'] < LU_MIN:
            neuf['activite'] = avant['activite']
            if t - avant['lu_ts'] < LU_FENETRE:              # la quantité lue se compte sur toute la fenêtre
                neuf |= {'lu': avant['lu'], 'lu_ts': avant['lu_ts']}
        with open(p + '.tmp', 'w', encoding='utf-8') as f:
            json.dump(neuf, f)
        os.replace(p + '.tmp', p)
        return {'sessions': abs(n), 'calme': t - neuf['activite']}
    finally:
        os.close(v)


# ================================================================================================ gel
def ports() -> list[int]:
    """Ports de l'export : 3260, et ceux des portails réglés."""
    from .agent import ops
    out = {PORT}
    with contextlib.suppress(OSError), open(os.path.join(ops.ETC, 'fabrics.conf'), encoding='utf-8', errors='replace') as f:
        out |= {int(m) for m in re.findall(r'(?m)^ Portal: \S*[\].0-9]:(\d{1,5})$', f.read()) if 0 < int(m) < 65536}
    return sorted(out)


def regles(duree: int = REFUS_MAX) -> str:
    """Table à part : ni le pare-feu de kassette ni celui de mhVTL ne sont touchés, recharger l'un ou l'autre ne lève rien."""
    p = ', '.join(f'{x} timeout {int(duree)}s' for x in ports())
    return (f'table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n'
            f'  set ports {{ type inet_service; flags timeout; elements = {{ {p} }}; }}\n'
            '  chain entree {\n    type filter hook input priority -10; policy accept;\n'
            '    tcp dport @ports ct state new reject with tcp reset\n'
            '    tcp dport @ports drop\n  }\n}\n')


def _nft(args: list[str], entree: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(['/usr/sbin/nft', *args], input=entree, capture_output=True, text=True, timeout=30)


def geler() -> None:
    """Plus aucune nouvelle session, plus aucun ordre d'un client n'arrive ; ceux déjà reçus se terminent."""
    r = _nft(['-f', '-'], regles())
    if r.returncode:
        raise RuntimeError(f'nft failed: {r.stderr.strip()[:200]}')


def pose() -> bool:
    return _nft(['list', 'table', 'inet', TABLE]).returncode == 0


def retablir() -> None:
    """Export rouvert à tous. Sans effet s'il l'est déjà."""
    if _nft(['delete', 'table', 'inet', TABLE]).returncode and pose():
        raise RuntimeError('iSCSI sessions still refused')
