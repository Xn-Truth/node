"""
Utilitas signing untuk node -- REVISI dari usulan awal Anda di node-3.md.

DUA PERUBAHAN UTAMA dibanding versi awal, berdasarkan hal yang sudah saya
uji langsung secara empiris di sesi sebelumnya:

1. DOMAIN SEPARATION
   Setiap konteks pesan (metrics vs challenge) diberi prefix byte yang
   berbeda sebelum ditandatangani. Ini untuk mencegah signature dari satu
   endpoint (/challenge, yang menandatangani string bebas) disalahgunakan
   sebagai bukti signature yang sah untuk endpoint lain (/metrics).

   Catatan kejujuran: prinsip "domain separation" ini adalah praktik
   rekayasa kriptografi yang cukup mapan dan saya cukup yakin
   kebenarannya secara umum, tapi saya TIDAK mengutip paper/RFC spesifik
   untuk klaim ini di sini -- ini pengetahuan umum, bukan kutipan dari
   sumber yang bisa saya tunjuk secara spesifik.

2. MENGEMBALIKAN BYTES ASLI YANG DITANDATANGANI
   sign_with_domain() mengembalikan bytes PERSIS yang ditandatangani,
   supaya bytes itu bisa dikirim apa adanya ke verifier -- bukan
   dibiarkan di-serialize ulang oleh JSON encoder framework (FastAPI/
   Starlette), yang SUDAH TERBUKTI lewat pengujian langsung di sesi
   sebelumnya menghasilkan urutan key & format spasi yang berbeda dari
   bytes yang ditandatangani. Rekonstruksi ulang MASIH BISA cocok kalau
   verifier memakai Python dengan parameter json.dumps yang identik
   (juga sudah saya buktikan), tapi itu rapuh -- mengirim bytes asli
   secara eksplisit menghindari ketergantungan pada asumsi itu sama
   sekali.
"""

from __future__ import annotations

import base64
from typing import Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# Domain separation tags. STRING INI HARUS SAMA PERSIS di sisi node
# (saat signing) dan di sisi verifier/AI agent (saat verifikasi) --
# kalau berbeda satu karakter pun, verifikasi akan gagal.
DOMAIN_METRICS: bytes = b"DEPIN-METRICS-V1:"
DOMAIN_CHALLENGE: bytes = b"DEPIN-CHALLENGE-V1:"


def sign_with_domain(
    private_key: Ed25519PrivateKey, domain: bytes, payload_bytes: bytes
) -> Tuple[bytes, str]:
    """
    Menandatangani payload_bytes dengan prefix domain tertentu.

    Return:
        (signed_message, signature_base64)
        signed_message  -- bytes PERSIS yang ditandatangani (domain + payload),
                            wajib dikirim apa adanya ke verifier.
        signature_base64 -- signature dalam format base64 string, siap
                            dimasukkan ke response JSON.
    """
    signed_message = domain + payload_bytes
    signature = private_key.sign(signed_message)
    return signed_message, base64.b64encode(signature).decode("ascii")


def verify_with_domain(
    public_key: Ed25519PublicKey,
    signed_message: bytes,
    signature_base64: str,
) -> bool:
    """
    Verifikasi signature terhadap signed_message yang diterima APA ADANYA
    dari node (bukan hasil rekonstruksi ulang).

    Disertakan di modul node ini juga (bukan cuma di sisi AI agent)
    supaya bisa dipakai untuk self-test saat development -- lihat
    test_signing.py.

    Mengembalikan True/False, tidak melempar exception ke pemanggil.
    """
    try:
        signature = base64.b64decode(signature_base64)
        public_key.verify(signature, signed_message)
        return True
    except Exception:
        return False
