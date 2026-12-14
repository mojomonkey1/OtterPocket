"""Envelope encryption and master key handling."""

import base64
import os
import stat

import pytest
from cryptography.exceptions import InvalidTag

from otterpocket import keys


@pytest.fixture
def ring():
    return keys.KeyRing(os.urandom(32))


def test_wrap_and_unwrap_round_trip(ring):
    secret = os.urandom(32)
    assert ring.unwrap(ring.wrap(secret)) == secret


def test_wrapping_twice_gives_different_ciphertext(ring):
    secret = os.urandom(32)
    assert ring.wrap(secret) != ring.wrap(secret)  # fresh nonce every time


def test_file_encryption_round_trip(ring):
    ciphertext, wrapped, nonce = keys.encrypt_file_bytes(ring, b"evidence bytes", "id-1")
    assert b"evidence bytes" not in ciphertext
    assert keys.decrypt_file_bytes(ring, ciphertext, wrapped, nonce, "id-1") == b"evidence bytes"


def test_tampered_ciphertext_is_detected(ring):
    ciphertext, wrapped, nonce = keys.encrypt_file_bytes(ring, b"evidence bytes", "id-1")
    flipped = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    with pytest.raises(InvalidTag):
        keys.decrypt_file_bytes(ring, flipped, wrapped, nonce, "id-1")


def test_file_cannot_be_swapped_onto_another_record(ring):
    ciphertext, wrapped, nonce = keys.encrypt_file_bytes(ring, b"evidence bytes", "id-1")
    with pytest.raises(InvalidTag):
        keys.decrypt_file_bytes(ring, ciphertext, wrapped, nonce, "id-2")


def test_wrong_master_key_cannot_unwrap(ring):
    other = keys.KeyRing(os.urandom(32))
    with pytest.raises(InvalidTag):
        other.unwrap(ring.wrap(b"x" * 32))


def test_derived_keys_differ_from_each_other(ring):
    assert ring.audit_key != ring.csrf_key


def test_master_key_file_is_created_owner_only(tmp_path, monkeypatch):
    monkeypatch.delenv("OTTERPOCKET_MASTER_KEY", raising=False)
    path = tmp_path / "master.key"
    key = keys.load_master_key(path)
    assert len(key) == 32
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert keys.load_master_key(path) == key  # same key on the next start


def test_environment_variable_wins_over_file(tmp_path, monkeypatch):
    key = os.urandom(32)
    monkeypatch.setenv("OTTERPOCKET_MASTER_KEY", base64.b64encode(key).decode())
    assert keys.load_master_key(tmp_path / "unused.key") == key
    assert not (tmp_path / "unused.key").exists()


def test_master_key_must_be_32_bytes():
    with pytest.raises(ValueError):
        keys.KeyRing(b"short")
