# python:3.12-slim dipakai sebagai contoh -- cek kompatibilitas dengan
# dependency Anda sebelum dipakai untuk produksi, saya belum
# memverifikasi ini adalah versi "terbaik" saat ini.

# Stage 1: build dependencies
FROM python:3.12-slim AS builder
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --target=/install -r requirements.txt

# Stage 2: runtime
FROM python:3.12-slim
WORKDIR /app

# UNTUK LATENCY_METHOD=ping (opsional, default config sekarang "tcp"
# sehingga baris ini TIDAK WAJIB): install binary ping.
# CATATAN: baris di bawah ini BELUM saya uji langsung menyelesaikan
# masalah -- ini perkiraan solusi berdasarkan pengetahuan umum paket apt
# untuk Debian, bukan sesuatu yang sudah saya verifikasi bekerja.
# RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
#     && rm -rf /var/lib/apt/lists/*

RUN groupadd -r depin && useradd -r -g depin depinuser

COPY --from=builder /install /usr/local/lib/python3.12/site-packages
COPY app ./app

RUN mkdir -p /app/keys /app/credentials && chown -R depinuser:depin /app

USER depinuser
EXPOSE 8080

CMD ["python", "-m", "app.main"]
