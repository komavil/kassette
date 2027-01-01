"""Affichage : une classe de kassette ne prend pas la place d'un composant commun, aucune valeur vide écrite à l'écran."""
import re
from pathlib import Path

RACINE = Path(__file__).resolve().parents[2]
STATIC = RACINE / 'kassette' / 'api' / 'static'
APP = (STATIC / 'app.js').read_text(encoding='utf-8')


def test_cellules_sans_composant_fixe():
    """La charte commune fixe .detail (panneau latéral), .toast, .dlg… à l'écran : une cellule de tableau qui en porte
    le nom sort du tableau et couvre la page."""
    css = re.sub(r'/\*.*?\*/', '', (RACINE / 'kassette/_vendor/ksocle/web/charte/charte.css').read_text(encoding='utf-8'), flags=re.S)
    fixes = {c for sel, corps in re.findall(r'([^{}]+)\{([^{}]*)\}', css) if re.search(r'position:\s*fixed', corps)
             for c in re.findall(r'^\s*\.([\w-]+)\s*$', sel)}
    assert 'detail' in fixes
    # colonnes de table() : [titre, valeur, classe de la cellule]
    cellules = {c for m in re.findall(r"=> .*?, '([\w -]+)'\]", APP) for c in m.split()}
    assert cellules and not cellules & fixes, cellules & fixes
    assert not {c for c in fixes if re.search(rf'\btd\.{c}\b', (STATIC / 'styles.css').read_text(encoding='utf-8'))}


def test_aucune_valeur_vide_affichee():
    """append() du navigateur écrit « false » ou « null » : pas de « condition && élément » en argument."""
    fautes = [ligne.strip()[:120] for ligne in APP.splitlines() if re.search(r"\.append\((?:[^()]*, )?(?:\w+\([^()]*\)|\w+) && ", ligne)]
    assert not fautes, fautes
