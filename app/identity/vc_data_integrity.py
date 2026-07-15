"""
Implementasi penerbitan & verifikasi Verifiable Credential (VC) memakai
Data Integrity Proof, cryptosuite `eddsa-jcs-2022`.

STATUS KEJUJURAN -- MOHON DIBACA SEBELUM DIPAKAI SERIUS:

Implementasi ini disusun berdasarkan pembacaan langsung dokumen resmi
W3C berikut (dicek lewat pencarian web pada sesi ini):
    - https://www.w3.org/TR/vc-di-eddsa/
    - https://www.w3.org/TR/vc-di-eddsa-1.1/
Alur yang diikuti: proof configuration -> canonicalization (JCS/RFC 8785)
-> SHA-256 hashing (proofConfig dan document dihash terpisah, lalu
digabung: proofConfigHash + transformedDocumentHash) -> signing hasil
gabungan hash tersebut dengan Ed25519 -> proofValue di-encode multibase
base58-btc (prefix 'z').

YANG SUDAH DIUJI: sign lalu verify dengan kode ini sendiri menghasilkan
hasil yang konsisten (VC asli -> valid, VC yang diubah sedikit -> invalid).
Ini membuktikan konsistensi INTERNAL.

YANG BELUM DIUJI DAN PERLU DIKETAHUI: saya TIDAK memverifikasi
implementasi ini terhadap test vector resmi W3C atau terhadap
implementasi pihak lain (misalnya library eddsa-jcs-2022-cryptosuite
dari Digital Bazaar). Artinya saya TIDAK BISA menjamin VC yang
dihasilkan di sini akan diterima sebagai valid oleh verifier lain yang
mengikuti spesifikasi secara ketat -- ada kemungkinan ada detail kecil
(urutan hash, format tanggal, dll) yang meleset dari spesifikasi asli
tanpa saya sadari. Sebelum dipakai untuk keperluan yang butuh
interoperabilitas nyata (misalnya AI agent yang dibangun terpisah, atau
verifier di luar kontrol Anda), sebaiknya divalidasi lebih lanjut
terhadap test suite resmi:
    https://github.com/w3c/vc-di-eddsa-test-suite

Dependency `rfc8785` (JSON Canonicalization Scheme) dipakai di sini --
ini package pihak ketiga versi 0.1.x yang saya temukan tersedia di PyPI,
BUKAN package resmi dari W3C. Saya belum memverifikasi sendiri
kebenaran implementasinya terhadap seluruh test vector RFC 8785.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Optional

import base58
import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

CRYPTOSUITE = "eddsa-jcs-2022"


def _canonicalize(document: dict) -> bytes:
    """Kanonikalisasi JSON memakai JCS (RFC 8785)."""
    return rfc8785.dumps(document)


def _compute_hash_data(document_without_proof: dict, proof_config: dict) -> bytes:
    """
    hashData = SHA-256(canonicalProofConfig) || SHA-256(transformedDocument)

    Urutan penggabungan (proofConfigHash lebih dulu) mengikuti bacaan saya
    atas teks spesifikasi -- lihat catatan ketidakpastian di docstring
    modul ini.
    """
    canonical_proof_config = _canonicalize(proof_config)
    transformed_document = _canonicalize(document_without_proof)

    proof_config_hash = hashlib.sha256(canonical_proof_config).digest()
    transformed_document_hash = hashlib.sha256(transformed_document).digest()

    return proof_config_hash + transformed_document_hash


def create_proof(
    document: dict,
    private_key: Ed25519PrivateKey,
    verification_method: str,
    proof_purpose: str = "assertionMethod",
    created: Optional[str] = None,
) -> dict:
    """
    Menerbitkan (issue) dokumen (VC) dengan Data Integrity Proof.

    Args:
        document: dokumen VC TANPA proof (dict biasa)
        private_key: private key Ed25519 milik issuer
        verification_method: identifier verification method issuer,
            biasanya berbentuk "did:...#key-id" -- lihat catatan di
            identity/did.py soal status skema DID yang dipakai
        proof_purpose: default "assertionMethod" (dipakai umum untuk
            penerbitan credential; nilai lain seperti "authentication"
            dipakai untuk konteks berbeda seperti presentation)
        created: timestamp ISO 8601 UTC; kalau None, dipakai waktu saat ini

    Returns:
        dict dokumen VC LENGKAP dengan field "proof" terlampir
        (ini yang disebut "secured document" dalam istilah spesifikasi)
    """
    if created is None:
        created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    proof_config = {
        "type": "DataIntegrityProof",
        "cryptosuite": CRYPTOSUITE,
        "created": created,
        "verificationMethod": verification_method,
        "proofPurpose": proof_purpose,
    }
    # Sesuai bacaan saya atas spesifikasi: kalau dokumen punya @context,
    # proof ikut menyalin @context yang sama.
    if "@context" in document:
        proof_config["@context"] = document["@context"]

    hash_data = _compute_hash_data(document, proof_config)
    signature = private_key.sign(hash_data)
    proof_value = "z" + base58.b58encode(signature).decode("ascii")

    proof = dict(proof_config)
    proof["proofValue"] = proof_value

    secured_document = dict(document)
    secured_document["proof"] = proof
    return secured_document


def verify_proof(secured_document: dict, public_key: Ed25519PublicKey) -> bool:
    """
    Memverifikasi Data Integrity Proof pada sebuah VC.

    Mengembalikan True/False, tidak melempar exception ke pemanggil.
    Lihat catatan ketidakpastian interoperabilitas di docstring modul ini
    -- fungsi ini konsisten dengan create_proof() di modul yang sama,
    tapi belum tervalidasi terhadap implementasi pihak lain.
    """
    try:
        document_copy = dict(secured_document)
        proof = document_copy.pop("proof")
        proof_value = proof["proofValue"]

        if not proof_value.startswith("z"):
            return False

        proof_config = {k: v for k, v in proof.items() if k != "proofValue"}

        hash_data = _compute_hash_data(document_copy, proof_config)
        signature = base58.b58decode(proof_value[1:])

        public_key.verify(signature, hash_data)
        return True
    except Exception:
        return False
