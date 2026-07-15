"""
Manajemen keypair identitas node (tidak berubah dari draf sebelumnya).

Ed25519 dipilih karena kompatibel dengan Data Integrity EdDSA Cryptosuites
v1.0, yang berdasarkan pencarian web yang sudah saya lakukan di sesi
sebelumnya, berstatus W3C Recommendation per 15 Mei 2025. Status ini
sebaiknya dicek ulang di https://www.w3.org/TR/vc-di-eddsa/ kalau Anda
membaca ini jauh setelah sekarang.

CATATAN KEAMANAN:
- Private key TIDAK PERNAH boleh disertakan di dalam image Docker.
- File key dimuat lewat volume mount saat runtime.
- Kode ini belum melakukan enkripsi tambahan pada file private key di
  disk (disimpan sebagai PEM tanpa password).
"""

import os
from typing import Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization


def load_or_generate_keypair(
    path: str,
) -> Tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    if os.path.exists(path):
        with open(path, "rb") as f:
            private_key = serialization.load_pem_private_key(
                f.read(), password=None
            )
    else:
        private_key = Ed25519PrivateKey.generate()
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(pem)

    public_key = private_key.public_key()
    return private_key, public_key


def load_public_key_pem(path: str) -> Optional[Ed25519PublicKey]:
    """
    Memuat public key Ed25519 dari file PEM.
    Mengembalikan None kalau file tidak ada -- pemanggil yang memutuskan
    bagaimana menangani ketiadaan file ini (misalnya melewati langkah
    verifikasi opsional).
    """
    if not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def public_key_raw_bytes(public_key: Ed25519PublicKey) -> bytes:
    """Raw bytes public key (32 byte untuk Ed25519)."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
