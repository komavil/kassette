"""Ports : la source unique (tools/docs/ports_data.py) suit le pare-feu livré et le code ; fichiers générés à jour
(contrôles du rendu : tools/docs/test_ports_schemas.py, composant commun)."""
import re
import shutil
import subprocess
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RACINE / 'tools' / 'docs'))
from ports_data import DONNEES  # noqa: E402

FLOWS = {f['id']: f for f in DONNEES['flows']}
ENTRANTS = ('https', 'iscsi')   # ouverts d'usine ; SSH : par le socle, avec l'accès système


def test_ports_entrants_egaux_au_pare_feu():
    nft = (RACINE / 'appliance' / 'nftables.conf').read_text()
    ouverts = {int(p) for p in re.findall(r'^ +tcp dport (\d+) accept', nft, re.M)} | {int(p) for p in re.findall(r'tcp dport (\d+) redirect', nft)}
    assert ouverts == {int(FLOWS[i]['port']) for i in ENTRANTS} == {443, 3260}
    assert 'tcp dport 22' not in nft and FLOWS['acces-ssh']['required'] is False
    assert all(FLOWS[i]['proto'] == 'TCP' for i in ENTRANTS)
    assert 'udp sport 67 udp dport 68 accept' in nft and FLOWS['dhcp']['port'] == '68 → 67'
    assert '546' not in nft and 'dhcpv6' not in FLOWS


def test_port_par_defaut_de_l_interface():
    nft = (RACINE / 'appliance' / 'nftables.conf').read_text()
    assert 'tcp dport 443 redirect to :8443' in nft and FLOWS['https']['port'] == '443'


def test_fichiers_generes_a_jour(tmp_path):
    # régénérés dans une copie : le dépôt n'est jamais modifié par un essai
    shutil.copytree(RACINE / 'kassette', tmp_path / 'kassette', ignore=shutil.ignore_patterns('__pycache__'), copy_function=shutil.copyfile)
    shutil.copytree(RACINE / 'tools' / 'docs', tmp_path / 'tools' / 'docs', ignore=shutil.ignore_patterns('__pycache__'), copy_function=shutil.copyfile)
    (tmp_path / 'docs' / 'images').mkdir(parents=True)
    r = subprocess.run([sys.executable, '-B', str(tmp_path / 'tools' / 'docs' / 'schema-ports.py')], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    gen = r.stdout.split()
    assert len(gen) >= 11
    for f in gen:
        assert (tmp_path / f).read_bytes() == (RACINE / f).read_bytes(), f'{f} : lancer tools/docs/schema-ports.py'


def test_interface_charge_la_section_commune():
    html = (RACINE / 'kassette' / 'api' / 'static' / 'index.html').read_text()
    for f in ('ports.css', 'ports-data.js', 'ports-view.js'):
        assert f'/static/{f}' in html
    assert '<style' not in (RACINE / 'kassette' / 'api' / 'static' / 'ports-data.js').read_text()


def test_chaque_flux_complet():
    for f in DONNEES['flows']:
        assert f['proto'] in ('TCP', 'UDP', 'UDP+TCP')
        for k in ('src', 'dst'):
            v = f[k]
            assert (isinstance(v, str) and v.strip()) or (set(v) == {'fr', 'en'} and all(x.strip() for x in v.values()))
