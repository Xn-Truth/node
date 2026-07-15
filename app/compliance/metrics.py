"""
Compliance Layer (sisi node) -- metrik fisik yang akan dievaluasi AI agent
terhadap ambang batas kepatuhan.

CATATAN KEJUJURAN PENTING:
1. Fungsi `_measure_latency_ping()` di bawah ini SUDAH TERBUKTI GAGAL
   (FileNotFoundError) saat saya uji langsung di sandbox saya sebelumnya,
   karena binary `ping` tidak tersedia secara default di lingkungan mirip
   container minimal. Saya BELUM menguji langsung di image
   `python:3.12-slim` yang sesungguhnya dipakai Dockerfile ini -- jadi
   ini perkiraan berbasis pola umum (image minimal biasanya tidak
   menyertakan `ping`), bukan kepastian 100% untuk image itu spesifik.

2. Karena itu, DEFAULT method diubah ke "tcp" (lihat
   `_measure_latency_tcp_connect`) yang tidak bergantung pada binary
   eksternal. PENTING: ini BUKAN pengukuran ICMP round-trip yang sama
   persis dengan ping -- ini mengukur waktu membuka koneksi TCP, secara
   teknis berbeda. Kalau Anda perlu ping ICMP yang sesungguhnya untuk
   validitas metodologis tesis, gunakan method="ping" TAPI Dockerfile
   WAJIB menambahkan `iputils-ping` (lihat Dockerfile) -- baris instalasi
   itu belum saya uji langsung.

3. "Konsumsi daya" yang disebut sebagai variabel telemetri di proposal
   tesis (Bab III.3) BELUM diimplementasikan di sini. Sejauh pengetahuan
   saya, psutil tidak menyediakan pengukuran daya yang portable dan
   akurat di semua platform tanpa akses hardware/sensor khusus -- saya
   tidak ingin memberi implementasi yang terlihat lengkap padahal belum
   terverifikasi akurat. Ini perlu didiskusikan sebagai keputusan
   metodologis terpisah (estimasi kasar? simulasi? dinyatakan sebagai
   batasan penelitian?).

4. "Akurasi data sensor" yang juga disebut di variabel telemetri proposal
   tidak disertakan di sini karena jenis resource node masih generik
   (belum ditentukan storage/compute/bandwidth/sensor).
"""

import socket
import subprocess
import time

import psutil


def _measure_latency_ping(host: str = "8.8.8.8", timeout_s: float = 1.0) -> float:
    """
    PERINGATAN: sudah terbukti gagal (FileNotFoundError) di pengujian
    sandbox saya karena binary ping tidak tersedia. -1.0 yang dihasilkan
    di sini BISA berarti "koneksi benar-benar terputus" ATAU "binary ping
    tidak ada di container" -- dua kondisi ini TIDAK BISA dibedakan hanya
    dari angka -1.0 saja. Ini keterbatasan penting saat interpretasi data.
    """
    try:
        out = subprocess.check_output(
            ["ping", "-c", "1", "-W", str(int(timeout_s)), host],
            universal_newlines=True,
            stderr=subprocess.DEVNULL,
        )
        return float(out.split("time=")[1].split(" ")[0])
    except Exception:
        return -1.0


def _measure_latency_tcp_connect(
    host: str = "8.8.8.8", port: int = 53, timeout_s: float = 1.0
) -> float:
    """
    Alternatif tanpa bergantung pada binary eksternal -- mengukur waktu
    membuka koneksi TCP ke host:port. BUKAN pengukuran ICMP echo seperti
    ping -- jangan disamakan sebagai angka yang setara secara metodologis.
    """
    start = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            pass
        return round((time.monotonic() - start) * 1000, 2)
    except Exception:
        return -1.0


def get_physical_metrics(latency_method: str = "tcp") -> dict:
    """
    latency_method: "ping" atau "tcp" (default "tcp" -- lihat catatan di
    docstring modul ini soal alasan perubahan default ini).
    """
    cpu_percent = psutil.cpu_percent(interval=None)
    mem = psutil.virtual_memory()
    available_mem_mb = round(mem.available / (1024 * 1024), 2)

    if latency_method == "ping":
        latency = _measure_latency_ping()
    else:
        latency = _measure_latency_tcp_connect()

    return {
        "cpu_utilization_percent": cpu_percent,
        "memory_available_mb": available_mem_mb,
        "network_latency_ms": latency,
        "latency_measurement_method": latency_method,
    }
