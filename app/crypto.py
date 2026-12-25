"""Envelope encryption with AES-256-GCM.

Every file gets its own random 256-bit data key (DEK). The DEK encrypts the
file and is then itself encrypted ("wrapped") with the master key (KEK).
Nothing in this module touches disk or network.
"""
import base64
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ALGORITHM = "AES-256-GCM"
KEY_LEN = 32  # 256 bits
IV_LEN = 12  # 96 bits
TAG_LEN = 16  # 128 bits


class TamperedError(Exception):
    """The GCM tag did not verify, or the metadata is not what we wrote."""


@dataclass
class FileInfo:
    name: str
    size: int
    uploaded_at: str


def parse_master_key(encoded: str) -> bytes:
    try:
        key = base64.b64decode(encoded.strip(), validate=True)
    except ValueError:
        key = b""
    if len(key) != KEY_LEN:
        raise ValueError("MASTER_KEY must be 32 random bytes encoded as base64")
    return key


def _seal(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, dict]:
    """Encrypt with a fresh random IV. Returns the ciphertext and its IV and tag."""
    iv = os.urandom(IV_LEN)
    sealed = AESGCM(key).encrypt(iv, plaintext, aad)
    return sealed[:-TAG_LEN], {"iv": _b64(iv), "tag": _b64(sealed[-TAG_LEN:])}


def _open(key: bytes, ciphertext: bytes, box: dict, aad: bytes) -> bytes:
    iv, tag = _unb64(box["iv"]), _unb64(box["tag"])
    # Reject short tags explicitly: they would weaken authentication.
    if len(iv) != IV_LEN or len(tag) != TAG_LEN:
        raise TamperedError
    return AESGCM(key).decrypt(iv, ciphertext + tag, aad)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _unb64(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def _aad(purpose: str, file_id: str, size: int, uploaded_at: str) -> bytes:
    """Bind each ciphertext to its role, its file and the readable metadata.

    Changing any of these, or moving a ciphertext to another file, breaks the tag.
    """
    return json.dumps([1, ALGORITHM, purpose, file_id, size, uploaded_at]).encode()


class EnvelopeCipher:
    def __init__(self, master_key: bytes):
        self._kek = master_key

    def encrypt(self, file_id: str, name: str, plaintext: bytes) -> tuple[bytes, dict]:
        """Return the ciphertext and the metadata that must be stored with it."""
        size = len(plaintext)
        uploaded_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

        def aad(purpose):
            return _aad(purpose, file_id, size, uploaded_at)

        dek = os.urandom(KEY_LEN)
        ciphertext, content_box = _seal(dek, plaintext, aad("content"))
        name_ct, name_box = _seal(dek, name.encode(), aad("name"))
        wrapped, dek_box = _seal(self._kek, dek, aad("dek"))
        return ciphertext, {
            "version": 1,
            "algorithm": ALGORITHM,
            "size": size,
            "uploaded_at": uploaded_at,
            "content": content_box,
            "name": {"ciphertext": _b64(name_ct), **name_box},
            "wrapped_dek": {"ciphertext": _b64(wrapped), **dek_box},
        }

    def read_info(self, file_id: str, metadata: dict) -> FileInfo:
        return self._unlock(file_id, metadata)[0]

    def decrypt(self, file_id: str, metadata: dict, ciphertext: bytes) -> tuple[FileInfo, bytes]:
        """Return the plaintext only if every tag verifies."""
        info, dek = self._unlock(file_id, metadata)
        aad = _aad("content", file_id, info.size, info.uploaded_at)
        with _tampering_check():
            return info, _open(dek, ciphertext, metadata["content"], aad)

    def _unlock(self, file_id: str, metadata: dict) -> tuple[FileInfo, bytes]:
        with _tampering_check():
            if metadata["version"] != 1 or metadata["algorithm"] != ALGORITHM:
                raise TamperedError
            size, uploaded_at = metadata["size"], metadata["uploaded_at"]
            box = metadata["wrapped_dek"]
            aad = _aad("dek", file_id, size, uploaded_at)
            dek = _open(self._kek, _unb64(box["ciphertext"]), box, aad)
            box = metadata["name"]
            aad = _aad("name", file_id, size, uploaded_at)
            name = _open(dek, _unb64(box["ciphertext"]), box, aad).decode()
            return FileInfo(name, size, uploaded_at), dek


class _tampering_check:
    """Metadata comes from storage, so any way it fails to parse is tampering."""

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type and issubclass(exc_type, (InvalidTag, KeyError, TypeError, ValueError)):
            raise TamperedError from None
        return False
