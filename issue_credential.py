"""
Skrip issuance VC -- DIJALANKAN OLEH OPERATOR (root of trust), BUKAN
bagian dari container node itu sendiri.

Ingat prinsip dari diskusi sebelumnya: node tidak boleh menerbitkan VC
untuk dirinya sendiri. Skrip ini mensimulasikan proses operator
menerbitkan NodeIdentityCredential untuk sebuah node, ditandatangani
dengan private key OPERATOR (bukan private key node).

Cara pakai (contoh):
    python issue_credential.py \
        --operator-key operator.key \
        --node-did did:node:xxxxx \
        --output credentials/node_vc.json

CATATAN: skrip ini generate operator key baru kalau belum ada, HANYA
untuk kemudahan testing/development. Untuk penggunaan yang lebih serius,
manajemen key operator (root of trust) perlu dipikirkan terpisah dan
lebih hati-hati -- ini di luar cakupan skrip sederhana ini.
"""

import argparse
import json
import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from app.identity.vc_data_integrity import create_proof
from app.identity.did import derive_did, ENTITY_AGENT
from app.identity.keys import public_key_raw_bytes


def load_or_generate_operator_key(path: str) -> Ed25519PrivateKey:
    if os.path.exists(path):
        with open(path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with open(path, "wb") as f:
        f.write(pem)
    return key


def main():
    parser = argparse.ArgumentParser(description="Terbitkan NodeIdentityCredential")
    parser.add_argument("--operator-key", default="operator.key")
    parser.add_argument("--node-did", required=True, help="DID node yang akan diterbitkan VC-nya")
    parser.add_argument("--output", default="credentials/node_vc.json")
    parser.add_argument(
        "--operator-pubkey-output",
        default=None,
        help="Path untuk simpan public key operator (default: sebelahan output VC, nama operator_public_key.pem)",
    )
    args = parser.parse_args()

    operator_key = load_or_generate_operator_key(args.operator_key)
    operator_public_bytes = public_key_raw_bytes(operator_key.public_key())
    operator_did = derive_did(ENTITY_AGENT, operator_public_bytes)
    # CATATAN: memakai ENTITY_AGENT untuk operator hanya penyederhanaan --
    # secara konsep operator/root-of-trust mungkin perlu skema tersendiri
    # yang belum didefinisikan di did.py, ini keputusan yang perlu Anda
    # pertimbangkan sendiri.

    unsigned_vc = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential", "NodeIdentityCredential"],
        "issuer": operator_did,
        "credentialSubject": {
            "id": args.node_did,
            "role": "generic",
        },
    }

    signed_vc = create_proof(
        unsigned_vc,
        operator_key,
        verification_method=f"{operator_did}#key-1",
    )

    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(signed_vc, f, indent=2)

    # Simpan public key operator -- node butuh ini untuk self-check VC
    # yang diterimanya (opsional, bukan verifikasi otoritatif -- itu
    # tetap tanggung jawab AI agent/verifier eksternal).
    pubkey_output = args.operator_pubkey_output or os.path.join(
        os.path.dirname(args.output) or ".", "operator_public_key.pem"
    )
    pubkey_pem = operator_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(pubkey_output, "wb") as f:
        f.write(pubkey_pem)

    print(f"VC diterbitkan untuk node_did={args.node_did}")
    print(f"issuer (operator) did={operator_did}")
    print(f"disimpan di: {args.output}")
    print(f"public key operator disimpan di: {pubkey_output}")


if __name__ == "__main__":
    main()
