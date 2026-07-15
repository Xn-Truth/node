"""
Orchestration Layer (sisi node) -- endpoint HTTP yang menjembatani node
dengan AI agent.

CATATAN PEMETAAN ARSITEKTUR (jujur soal ini bukan fakta baku):
Pemisahan "orchestration" (komunikasi/pertukaran laporan, file ini) dari
"compliance" (definisi & pengumpulan metrik, app/compliance/metrics.py)
adalah INTERPRETASI SAYA terhadap Bab III.2 proposal tesis Anda -- bukan
sesuatu yang dirinci sampai level file oleh dokumen tersebut. Sesuaikan
kalau pembimbing/penguji punya pemetaan berbeda.

REVISI dibanding draf node-3.md, berdasarkan hal yang sudah diuji
empiris di sesi sebelumnya:

1. /metrics sekarang mengirim field `signed_message` -- string mentah
   yang PERSIS ditandatangani -- terpisah dari `payload` yang mudah
   dibaca manusia. Verifier WAJIB memverifikasi signature terhadap
   `signed_message`, BUKAN terhadap hasil re-serialize ulang `payload`.
   Ini menghindari masalah yang sudah terbukti nyata: FastAPI/Starlette
   me-re-serialize payload dengan urutan key & spasi berbeda dari bytes
   yang ditandatangani.

2. /challenge sekarang memakai domain terpisah (DOMAIN_CHALLENGE, beda
   dari DOMAIN_METRICS) -- supaya signature dari satu endpoint tidak
   bisa disalahgunakan sebagai bukti di endpoint lain (celah yang saya
   sebut sebelumnya sebagai "signing oracle tanpa domain separation").

3. /challenge membatasi panjang nonce sebagai mitigasi TAMBAHAN (bukan
   solusi lengkap). Otentikasi SIAPA yang boleh memanggil /challenge
   (misal: hanya AI agent terdaftar) BELUM diimplementasikan -- endpoint
   ini masih bisa diakses siapa pun yang punya akses jaringan ke node.
   Ini keputusan desain terbuka yang perlu dilengkapi (allowlist IP,
   mutual TLS, atau skema lain) sebelum dipakai di luar development.
"""

import json
from typing import Optional

from fastapi import FastAPI, HTTPException
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.config import config
from app.core.worker import NodeWorker
from app.compliance.metrics import get_physical_metrics
from app.identity.crypto_utils import (
    sign_with_domain,
    DOMAIN_METRICS,
    DOMAIN_CHALLENGE,
)
from app.identity.vc_data_integrity import create_proof

MAX_NONCE_LENGTH = 128  # mitigasi kasar terhadap penyalahgunaan sebagai signing oracle


def create_app(
    worker: NodeWorker,
    credential: Optional[dict],
    private_key: Ed25519PrivateKey,
    node_did: str,
) -> FastAPI:
    app = FastAPI(title="DePIN Node API", version="0.2.0")

    @app.get("/health")
    def health():
        return {
            "status": "ok",
            "node_id": config.NODE_ID,
            "role": config.NODE_ROLE,
        }

    @app.get("/metrics")
    def metrics():
        payload = {
            "node_id": config.NODE_ID,
            "role": config.NODE_ROLE,
            "telemetry": {
                "operational": worker.get_metrics(),
                "physical": get_physical_metrics(config.LATENCY_METHOD),
            },
        }

        # Serialisasi deterministik untuk ditandatangani. INGAT: bytes
        # ini BISA berbeda dari hasil re-serialize `payload` oleh FastAPI
        # di response JSON di bawah -- karena itu bytes ASLI ini yang
        # dikirim eksplisit lewat field `signed_message`, bukan
        # dibiarkan diturunkan ulang oleh verifier.
        payload_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")

        signed_message, signature_b64 = sign_with_domain(
            private_key, DOMAIN_METRICS, payload_bytes
        )

        return {
            "payload": payload,
            "signed_message": signed_message.decode("utf-8"),
            "signature": signature_b64,
            "signature_domain": DOMAIN_METRICS.decode("ascii"),
        }

    @app.get("/challenge")
    def challenge(nonce: str):
        if len(nonce) == 0 or len(nonce) > MAX_NONCE_LENGTH:
            raise HTTPException(
                status_code=400,
                detail=f"nonce harus 1-{MAX_NONCE_LENGTH} karakter",
            )

        signed_message, signature_b64 = sign_with_domain(
            private_key, DOMAIN_CHALLENGE, nonce.encode("utf-8")
        )

        return {
            "nonce": nonce,
            "signed_message": signed_message.decode("utf-8"),
            "signature": signature_b64,
            "signature_domain": DOMAIN_CHALLENGE.decode("ascii"),
        }

    @app.get("/presentation")
    def presentation():
        """
        REVISI: sekarang benar-benar membentuk Verifiable Presentation
        yang ditandatangani oleh node (holder) sendiri -- bukan lagi VC
        mentah seperti draf sebelumnya.

        CATATAN KEJUJURAN:
        - `proofPurpose="authentication"` dipakai di sini berdasarkan
          pemahaman umum saya bahwa presentation (beda dari credential)
          lazimnya memakai purpose ini untuk membuktikan kontrol holder
          atas identitasnya saat presentasi -- TAPI saya belum
          memverifikasi ini secara spesifik terhadap teks normatif VC
          Data Integrity untuk konteks presentation. Ini perlu dicek
          ulang kalau presisi ini penting bagi Anda.
        - Struktur `create_proof()` yang dipakai di sini adalah
          implementasi saya sendiri (lihat identity/vc_data_integrity.py)
          yang SUDAH diuji konsisten secara internal, TAPI BELUM
          divalidasi terhadap test vector resmi W3C atau implementasi
          pihak lain -- lihat catatan lengkap di modul tersebut.
        """
        if credential is None:
            return {
                "error": "credential_not_loaded",
                "message": "Node belum memiliki Verifiable Credential.",
            }

        unsigned_presentation = {
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiablePresentation"],
            "holder": node_did,
            "verifiableCredential": [credential],
        }

        signed_presentation = create_proof(
            unsigned_presentation,
            private_key,
            verification_method=f"{node_did}#key-1",
            proof_purpose="authentication",
        )

        return signed_presentation

    return app
