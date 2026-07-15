"""
Memuat Verifiable Credential (VC) yang diterbitkan operator (root of
trust) sebelum node dijalankan. Tidak berubah secara struktural dari
draf sebelumnya.

CATATAN KEJUJURAN -- BELUM SELESAI:
Modul ini HANYA membaca file JSON. BELUM mengimplementasikan:
- Verifikasi signature pada VC itu sendiri (bahwa VC memang diterbitkan
  issuer yang sah)
- Pengecekan expiry (`validUntil`)
- Pengecekan status revocation

Ini masih jadi pekerjaan terbuka yang perlu dilengkapi sebelum sistem
ini bisa disebut aman untuk lingkungan produksi/evaluasi yang serius.
"""

import json
import os
from typing import Optional


def load_credential(path: str) -> Optional[dict]:
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)
