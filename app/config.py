"""
Konfigurasi node, dibaca dari environment variable.
Praktik umum "12-factor app" -- bukan sesuatu yang spesifik untuk DePIN.
"""

import os
from dotenv import load_dotenv

load_dotenv()


class Config:
    NODE_ID: str = os.getenv("NODE_ID", "unset-node-id")
    NODE_ROLE: str = os.getenv("NODE_ROLE", "generic")
    METRICS_PORT: int = int(os.getenv("METRICS_PORT", "8080"))
    PRIVATE_KEY_PATH: str = os.getenv("PRIVATE_KEY_PATH", "/app/keys/node.key")
    CREDENTIAL_PATH: str = os.getenv(
        "CREDENTIAL_PATH", "/app/credentials/node_vc.json"
    )

    # Opsional -- kalau tersedia, node melakukan self-check terhadap VC
    # yang diterimanya saat startup. Ini BUKAN pengganti verifikasi
    # otoritatif oleh AI agent, hanya sanity-check lokal.
    OPERATOR_PUBLIC_KEY_PATH: str = os.getenv(
        "OPERATOR_PUBLIC_KEY_PATH", "/app/credentials/operator_public_key.pem"
    )
    WORK_INTERVAL_SECONDS: float = float(os.getenv("WORK_INTERVAL_SECONDS", "5"))

    # "ping" (butuh binary ping + capability jaringan tertentu, sudah
    # terbukti gagal di pengujian sandbox saya) atau "tcp" (lebih portable,
    # tapi bukan pengukuran ICMP echo yang sesungguhnya).
    LATENCY_METHOD: str = os.getenv("LATENCY_METHOD", "tcp")


config = Config()
