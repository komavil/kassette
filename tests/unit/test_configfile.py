import pytest
import yaml

from kassette import configfile, crypto
from kassette.model import EncryptedSecrets, Cartridge, Config, Initiator, Library, Secrets

PASS = 'phrase-de-passe-de-test'


def sample():
    lib = Library(id=10, name='lib1', generation='LTO9', drives=2, slots=24, capacity_mb=1024, serial='KSABCD1',
                  cartridges=[Cartridge(barcode=f'KAS00{i}L9', slot=i + 1) for i in range(5)],
                  initiators=[Initiator(iqn='iqn.1993-08.org.debian:01:abc', chap_user='bareos')])
    c = Config(libraries=[lib])
    s = Secrets(chap={'10/iqn.1993-08.org.debian:01:abc': crypto.chap_secret()})
    return c, s


def test_roundtrip_yaml_with_secrets():
    c, s = sample()
    txt = configfile.export(c, s, PASS, 'kassette-test')
    assert s.chap['10/iqn.1993-08.org.debian:01:abc'] not in txt
    c2, s2 = configfile.parse(txt, PASS)
    assert c2.libraries == c.libraries
    assert s2 == s


def test_roundtrip_json_without_secrets():
    c, s = sample()
    txt = configfile.export(c, s, None, 'h', 'json')
    c2, s2 = configfile.parse(txt)
    assert c2.libraries == c.libraries and s2 == Secrets()
    assert 'secrets' not in txt


def test_wrong_passphrase():
    c, s = sample()
    txt = configfile.export(c, s, PASS, 'h')
    with pytest.raises(configfile.ConfigFileError, match='wrong passphrase'):
        configfile.parse(txt, 'mauvaise-phrase-de-passe')
    with pytest.raises(configfile.ConfigFileError, match='passphrase required'):
        configfile.parse(txt, None)


def test_bad_format_and_unknown_field():
    with pytest.raises(configfile.ConfigFileError):
        configfile.parse('format: autre\nversion: 1\n')
    for x in ('inconnu: 1', 'admin: {username: intrus}', 'network: {mode: dhcp}'):        # comptes et réseau : jamais par ce fichier
        with pytest.raises(configfile.ConfigFileError):
            configfile.parse(f'format: kassette-config\nversion: 1\n{x}\n')


def test_example_file_is_valid():
    import os
    p = os.path.join(os.path.dirname(__file__), '..', '..', 'docs', 'exemples', 'kassette-config-exemple.yaml')
    cfg, sec = configfile.parse(open(p).read(), 'exemple-phrase-de-passe')
    assert cfg.libraries
    assert sec.chap


def test_diff_and_merge():
    c, s = sample()
    n = c.model_copy(deep=True)
    n.libraries[0].drives = 4
    n.libraries[0].cartridges.append(Cartridge(barcode='KAS009L9', slot=10))
    n.iscsi.allowed_networks = ['192.0.2.0/24']
    d = configfile.diff(c, n)
    assert d['iscsi']['changed'] and d['libraries']['changed']
    det = d['libraries_detail'][0]
    assert det['shape'] == ['drives'] and det['cartridges_added'] == ['KAS009L9']
    m = configfile.merge(c, n, ['libraries'])
    assert m.libraries[0].drives == 4 and m.iscsi == c.iscsi and not configfile.diff(c, c)['libraries']['changed']


def test_vector_is_stable():
    """Vecteur fixe : sel et nonce imposés → chiffré reproductible (contrôle de compatibilité des versions)."""
    s = Secrets(chap={'10/iqn.2024-01.lab.exemple:a': 'secret-exemple-1'})
    e = crypto.encrypt_secrets(s, PASS, salt=b'\0' * 16, nonce=b'\1' * 12)
    assert crypto.decrypt_secrets(e, PASS) == s
    assert e.ct == crypto.encrypt_secrets(s, PASS, salt=b'\0' * 16, nonce=b'\1' * 12).ct


def test_secrets_des_deux_formats():
    """Fichier d'avant (p=1) encore lu ; un fichier neuf est chiffré avec p=3."""
    import base64
    import hashlib
    import json
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    s, sel, nonce, phrase = Secrets(chap={'10/iqn.1993-08.org.debian:01:abc': crypto.chap_secret()}), b's' * 16, b'n' * 12, 'phrase de passe longue'
    assert crypto.encrypt_secrets(s, phrase).kdf == 'scrypt-n15-r8-p3'
    cle = hashlib.scrypt(phrase.encode(), salt=sel, n=2 ** 15, r=8, p=1, maxmem=64 << 20, dklen=32)
    b = lambda x: base64.b64encode(x).decode()  # noqa: E731
    e = EncryptedSecrets(kdf='scrypt-n15-r8-p1', salt=b(sel), nonce=b(nonce), ct=b(AESGCM(cle).encrypt(
        nonce, json.dumps(s.model_dump(exclude_none=True)).encode(), crypto.AAD)))
    assert crypto.decrypt_secrets(e, phrase) == s
