"""Secrets CHAP et chiffrement de ceux d'un fichier de configuration.

Chiffrement des secrets : phrase de passe (12 caractères au moins) → scrypt N=2^15 r=8 p=3 (p=1 encore lu) → clé AES-256-GCM,
AAD « kassette-config-file-1 » (même construction que kstore).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os

from .model import EncryptedSecrets, Secrets

AAD = b'kassette-config-file-1'


def chap_secret() -> str:
    """16 caractères base64 = 96 bits aléatoires (maximum accepté par l'initiateur Windows : 16 caractères)."""
    return base64.b64encode(os.urandom(12)).decode()


def _key(passphrase: str, salt: bytes, kdf: str = 'scrypt-n15-r8-p3') -> bytes:
    if len(passphrase) < 12:
        raise ValueError('passphrase: 12 characters at least')
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=2 ** 15, r=8, p=int(kdf[-1]), maxmem=64 << 20, dklen=32)


def encrypt_secrets(sec: Secrets, passphrase: str, salt: bytes | None = None,
                    nonce: bytes | None = None) -> EncryptedSecrets:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt = salt or os.urandom(16)
    nonce = nonce or os.urandom(12)
    raw = json.dumps(sec.model_dump(exclude_none=True), sort_keys=True, separators=(',', ':')).encode()
    ct = AESGCM(_key(passphrase, salt)).encrypt(nonce, raw, AAD)
    return EncryptedSecrets(salt=base64.b64encode(salt).decode(), nonce=base64.b64encode(nonce).decode(),
                            ct=base64.b64encode(ct).decode())


def decrypt_secrets(enc: EncryptedSecrets | None, passphrase: str | None) -> Secrets:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if enc is None:
        return Secrets()
    if not passphrase:
        raise ValueError('the file holds encrypted secrets: passphrase required')
    try:
        raw = AESGCM(_key(passphrase, base64.b64decode(enc.salt), enc.kdf)).decrypt(
            base64.b64decode(enc.nonce), base64.b64decode(enc.ct), AAD)
    except InvalidTag:
        raise ValueError('wrong passphrase or altered secrets') from None
    return Secrets.model_validate(json.loads(raw))
