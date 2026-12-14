"""Key management: the one place that touches the master key.

How encryption works here (this is "envelope encryption", the same idea
AWS KMS uses):

  1. There is ONE master key. It lives outside the database, in an
     environment variable or a key file with owner-only permissions.
  2. Every evidence file gets its OWN random key (a "data key").
  3. The file is encrypted with its data key. The data key is then
     encrypted ("wrapped") with the master key and stored next to the file.

So stealing the database plus the evidence folder gets an attacker nothing
readable without the master key. To move to a real KMS later, only the
functions in this file need to change.

The master key is also used to derive two other keys (with HKDF, so they
are mathematically unrelated to each other):
  * the audit-log signing key (so a database admin can't forge history)
  * the CSRF signing key
"""

import base64
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_BYTES = 32          # 256-bit keys
NONCE_BYTES = 12        # standard size for AES-GCM


class KeyRing:
    def __init__(self, master_key):
        if len(master_key) != KEY_BYTES:
            raise ValueError("Master key must be exactly 32 bytes.")
        self._master = AESGCM(master_key)
        self.audit_key = _derive(master_key, b"otterpocket audit log v1")
        self.csrf_key = _derive(master_key, b"otterpocket csrf v1")

    # -- wrapping data keys -------------------------------------------------

    def wrap(self, data_key):
        """Encrypt a data key (or any small secret) with the master key."""
        nonce = os.urandom(NONCE_BYTES)
        return nonce + self._master.encrypt(nonce, data_key, b"wrapped-key")

    def unwrap(self, wrapped):
        nonce, ciphertext = wrapped[:NONCE_BYTES], wrapped[NONCE_BYTES:]
        # Raises InvalidTag if the wrapped key was altered or the master key is wrong.
        return self._master.decrypt(nonce, ciphertext, b"wrapped-key")


def _derive(master_key, label):
    return HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=None, info=label).derive(master_key)


def encrypt_file_bytes(keyring, plaintext, associated_id):
    """Encrypt one file. Returns (ciphertext, wrapped_key, nonce).

    associated_id (the evidence UUID) is bound into the encryption, so an
    encrypted file can't be swapped in for a different evidence record.
    """
    data_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_BYTES)
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, associated_id.encode())
    return ciphertext, keyring.wrap(data_key), nonce


def decrypt_file_bytes(keyring, ciphertext, wrapped_key, nonce, associated_id):
    """Decrypt one file. Raises InvalidTag if anything was tampered with."""
    data_key = keyring.unwrap(wrapped_key)
    return AESGCM(data_key).decrypt(nonce, ciphertext, associated_id.encode())


# ------------------------------------------------------------------ loading

def load_master_key(key_file):
    """Load the master key from OTTERPOCKET_MASTER_KEY, or from key_file.

    If neither exists, create a new key file readable only by its owner.
    In production, set the environment variable from a secrets manager
    instead of using a file.
    """
    from_env = os.environ.get("OTTERPOCKET_MASTER_KEY")
    if from_env:
        return base64.b64decode(from_env)

    key_file = Path(key_file)
    if key_file.exists():
        return base64.b64decode(key_file.read_text().strip())

    key = secrets.token_bytes(KEY_BYTES)
    key_file.parent.mkdir(parents=True, exist_ok=True)
    # Create the file with owner-only permissions from the start (no window
    # where it's world-readable).
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(base64.b64encode(key).decode())
    return key
