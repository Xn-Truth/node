"""
Derivasi DID mengikuti skema `did:node:...` / `did:agent:...` yang
disebut di proposal tesis (Bab III.2).

CATATAN KEJUJURAN PENTING -- BELUM SEPENUHNYA TERVERIFIKASI:
Saya sudah mencoba mencari apakah `did:node` / `did:agent` adalah metode
DID yang terdaftar resmi di W3C DID Specification Registries, tapi hasil
pencarian saya TIDAK menampilkan daftar lengkap seluruh metode terdaftar
-- jadi saya TIDAK BISA memastikan dengan pasti apakah nama ini sudah
dipakai pihak lain atau belum.

Yang bisa saya amati (bukan kesimpulan pasti): pola penamaan metode DID
yang saya temukan (did:key, did:web, did:ethr, did:hid, dll) umumnya
menunjukkan MEKANISME/TEKNOLOGI, bukan PERAN ENTITAS. Ini membuat saya
menduga did:node/did:agent kemungkinan adalah skema orisinal dari tesis
ini sendiri -- tapi ini dugaan berdasarkan pola, bukan pengecekan
menyeluruh. Sebaiknya ini didokumentasikan eksplisit di metodologi
sebagai bagian kontribusi Anda, dan/atau dicek ulang langsung ke
https://www.w3.org/TR/did-extensions-methods/ sebelum diklaim sebagai
sesuatu yang mengikuti standar yang sudah ada.

Encoding di bawah ini (base58 dari raw public key, tanpa multicodec
prefix) adalah PILIHAN SAYA sebagai implementasi sementara -- BUKAN
spesifikasi resmi apa pun, karena proposal tesis belum merinci encoding
persisnya. Ini keputusan desain yang perlu Anda tetapkan/dokumentasikan
sendiri.
"""

import base58

ENTITY_NODE = "node"
ENTITY_AGENT = "agent"


def derive_did(entity_type: str, public_key_raw_bytes: bytes) -> str:
    if entity_type not in (ENTITY_NODE, ENTITY_AGENT):
        raise ValueError(
            f"entity_type harus '{ENTITY_NODE}' atau '{ENTITY_AGENT}', "
            f"dapat: {entity_type!r}"
        )
    encoded = base58.b58encode(public_key_raw_bytes).decode("ascii")
    return f"did:{entity_type}:{encoded}"
