"""
Entrypoint utama node DePIN.

Alur startup:
1. Muat/generate keypair identitas node
2. Muat Verifiable Credential yang sudah diterbitkan operator (kalau ada)
3. Jalankan worker (loop kerja node) sebagai asyncio task
4. Jalankan server HTTP (Orchestration Layer API) sebagai asyncio task,
   private_key diteruskan ke create_app() untuk keperluan signing
5. Tangani SIGTERM/SIGINT untuk graceful shutdown
"""

import asyncio
import signal

import uvicorn

from app.config import config
from app.core.worker import NodeWorker
from app.identity.keys import (
    load_or_generate_keypair,
    load_public_key_pem,
    public_key_raw_bytes,
)
from app.identity.credentials import load_credential
from app.identity.did import derive_did, ENTITY_NODE
from app.identity.vc_data_integrity import verify_proof
from app.orchestration.api import create_app


async def main():
    # --- Identitas ---
    private_key, public_key = load_or_generate_keypair(config.PRIVATE_KEY_PATH)
    node_did = derive_did(ENTITY_NODE, public_key_raw_bytes(public_key))
    print(f"[node] identitas dimuat untuk NODE_ID={config.NODE_ID}, DID={node_did}")

    # --- Kredensial (VC) ---
    credential = load_credential(config.CREDENTIAL_PATH)
    if credential is None:
        print(
            "[node] PERINGATAN: belum ada Verifiable Credential di "
            f"{config.CREDENTIAL_PATH}. Endpoint /presentation akan "
            "melaporkan credential belum tersedia."
        )
    else:
        print("[node] Verifiable Credential berhasil dimuat")

        # --- Self-check VC (OPSIONAL, BUKAN verifikasi otoritatif) ---
        # Ini sekadar sanity-check lokal supaya operator tahu lebih awal
        # kalau VC yang di-mount rusak/tidak cocok dengan public key
        # operator yang tersedia. Verifikasi yang SEBENARNYA menentukan
        # apakah node dipercaya tetap dilakukan oleh AI agent/verifier
        # eksternal, bukan oleh node itu sendiri -- node memverifikasi
        # dirinya sendiri tidak bisa jadi bukti independen bagi pihak
        # luar, ini murni untuk membantu deteksi masalah konfigurasi.
        operator_pubkey = load_public_key_pem(config.OPERATOR_PUBLIC_KEY_PATH)
        if operator_pubkey is None:
            print(
                "[node] INFO: public key operator tidak ditemukan di "
                f"{config.OPERATOR_PUBLIC_KEY_PATH} -- self-check VC dilewati."
            )
        else:
            is_valid = verify_proof(credential, operator_pubkey)
            if is_valid:
                print("[node] Self-check VC: signature VALID terhadap public key operator")
            else:
                print(
                    "[node] PERINGATAN: Self-check VC GAGAL -- signature "
                    "tidak valid terhadap public key operator yang tersedia. "
                    "VC ini kemungkinan rusak, salah issuer, atau sudah diubah."
                )

    # --- Worker ---
    worker = NodeWorker(work_interval_seconds=config.WORK_INTERVAL_SECONDS)

    # --- HTTP app (Orchestration Layer) ---
    app = create_app(worker, credential, private_key, node_did)

    # --- Lifecycle & graceful shutdown ---
    loop = asyncio.get_event_loop()
    stop_event = asyncio.Event()

    def handle_stop(*_args):
        print("[node] menerima sinyal berhenti, memulai graceful shutdown...")
        worker.stop()
        stop_event.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, handle_stop)

    worker_task = asyncio.create_task(worker.run())

    uvicorn_config = uvicorn.Config(
        app,
        host="0.0.0.0",
        port=config.METRICS_PORT,
        log_level="info",
    )
    server = uvicorn.Server(uvicorn_config)
    server_task = asyncio.create_task(server.serve())

    await stop_event.wait()

    worker_task.cancel()
    server.should_exit = True
    await server_task

    print("[node] berhenti dengan bersih")


if __name__ == "__main__":
    asyncio.run(main())
