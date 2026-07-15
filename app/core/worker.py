"""
Logic kerja utama node -- IMPLEMENTASI COMPUTE NODE UNTUK TRAINING AI
(Opsi C, hasil diskusi): training gradient descent NYATA berskala kecil
memakai numpy, BUKAN simulasi asyncio.sleep() seperti draf sebelumnya.

CATATAN KEJUJURAN PENTING -- MOHON DIBACA:

1. INI KOMPUTASI SUNGGUHAN, BUKAN SIMULASI.
   Setiap siklus kerja benar-benar menghitung forward pass, loss (MSE),
   gradient, dan melakukan update bobot lewat gradient descent -- bukan
   angka acak yang diberi label seolah training. Ini sudah saya uji
   langsung sebelum diintegrasikan: loss menurun dari sekitar 7.17 ke
   0.0095 dalam 50 langkah pada data sintetis, dan bobot yang dipelajari
   mendekati bobot asli yang dipakai membangkitkan data.

2. TAPI INI SKALA SANGAT KECIL DAN SEDERHANA (linear regression, bukan
   neural network/LLM). Ini representasi KONSEP pelatihan terdistribusi,
   BUKAN representasi skala nyata dari pelatihan model besar (yang
   berdasarkan sumber yang saya baca sebelumnya, verifikasinya masih
   jadi tantangan riset terbuka bahkan bagi proyek skala besar seperti
   Bittensor/Gensyn). Sebaiknya dinyatakan eksplisit sebagai batasan
   penelitian di tesis Anda.

3. DATASET SINTETIS DIBANGKITKAN SEKALI SAAT NODE START (seed tetap:
   42) dan dipakai berulang -- bukan data nyata, dan bukan tugas yang
   didistribusikan oleh AI agent (karena mekanisme distribusi tugas
   sengaja ditunda, sesuai keputusan Anda). Kalau nanti distribusi tugas
   dari agent diimplementasikan, dataset/tugas ini semestinya datang
   dari luar (agent), bukan dibangkitkan sendiri oleh node seperti di
   sini.

4. TIDAK MENAMBAH KEAMANAN/VERIFIABILITY dibanding versi simulasi
   sebelumnya. Angka `current_loss` yang dilaporkan tetap SELF-ATTESTED
   -- operator nakal tetap bisa memodifikasi kode ini untuk melaporkan
   angka loss palsu, dan signature (dari crypto_utils.py) tetap valid
   karena memang node itu yang menandatangani angka (palsu) tersebut.
   Nilai tambah dari perubahan ini murni pada KREDIBILITAS NARATIF
   ("node ini benar-benar melakukan komputasi pembelajaran"), bukan
   pada penyelesaian masalah trust yang sudah kita bahas panjang lebar
   sebelumnya.

5. Dependency baru: `numpy` (ringan, jauh berbeda dari PyTorch yang
   sudah terbukti berukuran 532 MB saat saya cek sebelumnya).
"""

import asyncio
import time

import numpy as np


class NodeWorker:
    def __init__(
        self,
        work_interval_seconds: float = 2.0,
        n_samples: int = 200,
        n_features: int = 3,
        learning_rate: float = 0.05,
        random_seed: int = 42,
    ):
        self.start_time = time.time()
        self.tasks_processed = 0
        self.errors = 0
        self.running = False
        self.work_interval_seconds = work_interval_seconds

        # Placeholder untuk mekanisme distribusi beban kerja adaptif dari
        # AI agent -- endpoint yang mengizinkan agent MENGUBAH nilai ini
        # dari luar SENGAJA BELUM diimplementasikan (fitur ditunda sesuai
        # keputusan Anda). Di sini nilai ini dipakai sebagai pengali
        # jumlah gradient step per siklus.
        self.workload_intensity = 1.0

        # --- State training (Opsi C) ---
        # CATATAN: dataset sintetis dibangkitkan LOKAL oleh node sendiri
        # dengan seed tetap, semata untuk keperluan demonstrasi/testing.
        # Ini BUKAN representasi bagaimana tugas training akan
        # didistribusikan dalam sistem yang lebih matang (di mana
        # idealnya tugas/data datang dari AI agent/orchestrator).
        rng = np.random.default_rng(random_seed)
        self._X = rng.standard_normal((n_samples, n_features))
        true_w = rng.standard_normal(n_features)
        self._y = self._X @ true_w + rng.standard_normal(n_samples) * 0.1
        self._w = np.zeros(n_features)
        self._learning_rate = learning_rate
        self._steps_completed = 0
        self._current_loss: float | None = None

    async def run(self):
        self.running = True
        while self.running:
            try:
                await self._do_work()
                self.tasks_processed += 1
            except Exception:
                # CATATAN: exception ditelan supaya satu kegagalan siklus
                # tidak mematikan worker. Untuk produksi, tambahkan
                # logging yang layak di sini.
                self.errors += 1
            await asyncio.sleep(self.work_interval_seconds)

    async def _do_work(self):
        """
        Satu (atau beberapa, tergantung workload_intensity) langkah
        gradient descent NYATA pada model linear regression kecil.

        Jumlah langkah per siklus = round(workload_intensity), minimal 1.
        Ini pemetaan sederhana yang saya pilih sendiri -- bukan standar
        baku -- untuk menghubungkan konsep "intensitas beban kerja" yang
        sudah ada di kode sebelumnya dengan komputasi training nyata ini.
        """
        steps_this_cycle = max(1, round(self.workload_intensity))

        for _ in range(steps_this_cycle):
            predictions = self._X @ self._w
            error = predictions - self._y
            loss = float(np.mean(error ** 2))
            gradient = 2 * self._X.T @ error / len(self._X)

            self._w = self._w - self._learning_rate * gradient
            self._steps_completed += 1
            self._current_loss = loss

        # Beri kesempatan event loop lain berjalan -- komputasi numpy di
        # skala ini sangat cepat (order milidetik), jadi ini BUKAN delay
        # signifikan, hanya cooperative yield.
        await asyncio.sleep(0)

    def stop(self):
        self.running = False

    def get_metrics(self) -> dict:
        return {
            "uptime_seconds": round(time.time() - self.start_time, 2),
            "tasks_processed": self.tasks_processed,
            "errors": self.errors,
            "current_workload_intensity": self.workload_intensity,
            "training": {
                "steps_completed": self._steps_completed,
                "current_loss": (
                    round(self._current_loss, 6)
                    if self._current_loss is not None
                    else None
                ),
            },
        }
