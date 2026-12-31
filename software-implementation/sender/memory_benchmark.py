
import os
import csv
import time
import ctypes
import psutil
import threading
import subprocess
from pathlib import Path

# =====================================================
# CONFIGURATION
# =====================================================

BASE_DIR = Path(__file__).resolve().parent

ASCON_LIBRARY = BASE_DIR / "libascon.so"
HQC_LIBRARY = BASE_DIR / "libhqc.so"

HQC_ALG = os.getenv("HQC_ALG", "HQC-128")

CSV_FILE = BASE_DIR / "memory_results.csv"

PROCESS = psutil.Process(os.getpid())

# ASCON parameters
ASCON_KEY_SIZE = 16
ASCON_NONCE_SIZE = 16
ASCON_TAG_SIZE = 16

# Sample memory every 2 milliseconds
SAMPLE_INTERVAL = 0.002


# =====================================================
# MEMORY MONITOR
# =====================================================

class MemoryMonitor:

    def __init__(self):
        self.running = False
        self.peak_rss = 0
        self.baseline = 0
        self.thread = None

    def sample(self):
        while self.running:
            try:
                current = PROCESS.memory_info().rss
                self.peak_rss = max(self.peak_rss, current)
            except psutil.Error:
                pass

            time.sleep(SAMPLE_INTERVAL)

    def __enter__(self):
        self.baseline = PROCESS.memory_info().rss
        self.peak_rss = self.baseline

        self.running = True

        self.thread = threading.Thread(
            target=self.sample,
            daemon=True
        )

        self.thread.start()

        return self

    def __exit__(self, *args):
        # Capture the final reading before stopping.
        self.peak_rss = max(
            self.peak_rss,
            PROCESS.memory_info().rss
        )

        self.running = False
        self.thread.join()

    @property
    def peak_kb(self):
        return self.peak_rss / 1024

    @property
    def baseline_kb(self):
        return self.baseline / 1024

    @property
    def additional_peak_kb(self):
        return max(0, self.peak_rss - self.baseline) / 1024


# =====================================================
# CSV REPORT
# =====================================================

results = []


def benchmark(name, function):

    print(f"\nRunning: {name}")

    start = time.perf_counter()

    with MemoryMonitor() as monitor:
        result = function()

    elapsed = time.perf_counter() - start

    row = {
        "Operation": name,
        "Baseline RAM (KB)": round(monitor.baseline_kb, 2),
        "Peak RAM (KB)": round(monitor.peak_kb, 2),
        "Additional Peak RAM (KB)": round(
            monitor.additional_peak_kb, 2
        ),
        "Time (ms)": round(elapsed * 1000, 3)
    }

    results.append(row)

    print(f"Baseline RAM       : {row['Baseline RAM (KB)']} KB")
    print(f"Peak RAM           : {row['Peak RAM (KB)']} KB")
    print(f"Additional Peak    : {row['Additional Peak RAM (KB)']} KB")
    print(f"Execution Time     : {row['Time (ms)']} ms")

    return result


# =====================================================
# COMPILED LIBRARY SIZE
# =====================================================

def library_size(library):

    print(f"\nLibrary: {library.name}")

    if not library.exists():
        raise FileNotFoundError(library)

    file_size = library.stat().st_size

    print(f"File size: {file_size / 1024:.2f} KB")

    try:
        output = subprocess.check_output(
            ["size", "-B", str(library)],
            text=True
        )

        print(output)

    except (FileNotFoundError, subprocess.CalledProcessError):
        print("GNU size utility unavailable.")

    return file_size


# =====================================================
# C BUFFER HELPERS
# =====================================================

U8P = ctypes.POINTER(ctypes.c_ubyte)


def c_buffer(data):

    return (ctypes.c_ubyte * len(data)).from_buffer_copy(data)


# =====================================================
# LOAD ASCON
# =====================================================

def load_ascon():

    if not ASCON_LIBRARY.exists():
        raise FileNotFoundError(ASCON_LIBRARY)

    lib = ctypes.CDLL(str(ASCON_LIBRARY))

    lib.ascon_encrypt_c.argtypes = [
        U8P, U8P, U8P, ctypes.c_size_t,
        U8P, ctypes.c_size_t, U8P
    ]

    lib.ascon_encrypt_c.restype = ctypes.c_int

    lib.ascon_decrypt_c.argtypes = [
        U8P, U8P, U8P, ctypes.c_size_t,
        U8P, ctypes.c_size_t, U8P
    ]

    lib.ascon_decrypt_c.restype = ctypes.c_int

    return lib


# =====================================================
# LOAD HQC
# =====================================================

def load_hqc():

    if not HQC_LIBRARY.exists():
        raise FileNotFoundError(HQC_LIBRARY)

    lib = ctypes.CDLL(str(HQC_LIBRARY))

    lib.hqc_init.argtypes = [ctypes.c_char_p]
    lib.hqc_init.restype = ctypes.c_int

    for name in (
        "hqc_public_key_size",
        "hqc_secret_key_size",
        "hqc_ciphertext_size",
        "hqc_shared_secret_size"
    ):
        getattr(lib, name).restype = ctypes.c_size_t

    lib.hqc_keypair.argtypes = [U8P, U8P]
    lib.hqc_keypair.restype = ctypes.c_int

    lib.hqc_encaps.argtypes = [U8P, U8P, U8P]
    lib.hqc_encaps.restype = ctypes.c_int

    lib.hqc_decaps.argtypes = [U8P, U8P, U8P]
    lib.hqc_decaps.restype = ctypes.c_int

    if lib.hqc_init(HQC_ALG.encode()) != 0:
        raise RuntimeError("HQC initialization failed")

    return lib


# =====================================================
# MAIN BENCHMARK
# =====================================================

def main():

    print("=" * 55)
    print("       HQC + ASCON MEMORY BENCHMARK")
    print("=" * 55)

    # -----------------------------------------------
    # 1. Compiled code size
    # -----------------------------------------------

    ascon_file_size = library_size(ASCON_LIBRARY)
    hqc_file_size = library_size(HQC_LIBRARY)

    # -----------------------------------------------
    # 2. Python baseline
    # -----------------------------------------------

    benchmark("Python baseline", lambda: None)

    # -----------------------------------------------
    # 3. Load ASCON
    # -----------------------------------------------

    ascon = benchmark(
        "ASCON library loading",
        load_ascon
    )

    # -----------------------------------------------
    # 4. ASCON encryption/decryption
    # -----------------------------------------------

    key = bytes(range(ASCON_KEY_SIZE))
    nonce = bytes(range(ASCON_NONCE_SIZE))
    aad = b"MEDIMGv1"

    plaintext = os.urandom(1024 * 1024)  # 1 MB test data

    def ascon_encrypt():

        ciphertext = bytearray(
            len(plaintext) + ASCON_TAG_SIZE
        )

        result = ascon.ascon_encrypt_c(
            c_buffer(key),
            c_buffer(nonce),
            c_buffer(aad),
            len(aad),
            c_buffer(plaintext),
            len(plaintext),
            (ctypes.c_ubyte * len(ciphertext)).from_buffer(ciphertext)
        )

        if result != 0:
            raise RuntimeError("ASCON encryption failed")

        return bytes(ciphertext)

    ciphertext = benchmark(
        "ASCON encryption (1 MB)",
        ascon_encrypt
    )

    def ascon_decrypt():

        decrypted = bytearray(len(plaintext))

        result = ascon.ascon_decrypt_c(
            c_buffer(key),
            c_buffer(nonce),
            c_buffer(aad),
            len(aad),
            c_buffer(ciphertext),
            len(ciphertext),
            (ctypes.c_ubyte * len(decrypted)).from_buffer(decrypted)
        )

        if result != 0:
            raise RuntimeError("ASCON decryption failed")

        if bytes(decrypted) != plaintext:
            raise RuntimeError("ASCON plaintext mismatch")

        return True

    benchmark(
        "ASCON decryption (1 MB)",
        ascon_decrypt
    )

    # -----------------------------------------------
    # 5. Load HQC
    # -----------------------------------------------

    hqc = benchmark(
        "HQC library loading",
        load_hqc
    )

    PK_SIZE = hqc.hqc_public_key_size()
    SK_SIZE = hqc.hqc_secret_key_size()
    CT_SIZE = hqc.hqc_ciphertext_size()
    SS_SIZE = hqc.hqc_shared_secret_size()

    print("\nHQC PARAMETERS")
    print("Algorithm:", HQC_ALG)
    print("Public key size:", PK_SIZE, "bytes")
    print("Secret key size:", SK_SIZE, "bytes")
    print("Ciphertext size:", CT_SIZE, "bytes")
    print("Shared secret size:", SS_SIZE, "bytes")

    # -----------------------------------------------
    # 6. HQC key generation
    # -----------------------------------------------

    def generate_keys():

        pk = bytearray(PK_SIZE)
        sk = bytearray(SK_SIZE)

        result = hqc.hqc_keypair(
            (ctypes.c_ubyte * PK_SIZE).from_buffer(pk),
            (ctypes.c_ubyte * SK_SIZE).from_buffer(sk)
        )

        if result != 0:
            raise RuntimeError("HQC key generation failed")

        return bytes(pk), sk

    public_key, secret_key = benchmark(
        "HQC key generation",
        generate_keys
    )

    # -----------------------------------------------
    # 7. HQC encapsulation
    # -----------------------------------------------

    def encapsulate():

        ct = bytearray(CT_SIZE)
        ss = bytearray(SS_SIZE)
        pk_buffer = bytearray(public_key)

        result = hqc.hqc_encaps(
            (ctypes.c_ubyte * CT_SIZE).from_buffer(ct),
            (ctypes.c_ubyte * SS_SIZE).from_buffer(ss),
            (ctypes.c_ubyte * PK_SIZE).from_buffer(pk_buffer)
        )

        if result != 0:
            raise RuntimeError("HQC encapsulation failed")

        return bytes(ct), bytes(ss)

    kem_ciphertext, sender_ss = benchmark(
        "HQC encapsulation",
        encapsulate
    )

    # -----------------------------------------------
    # 8. HQC decapsulation
    # -----------------------------------------------

    def decapsulate():

        ct_buffer = bytearray(kem_ciphertext)
        ss = bytearray(SS_SIZE)

        result = hqc.hqc_decaps(
            (ctypes.c_ubyte * SS_SIZE).from_buffer(ss),
            (ctypes.c_ubyte * CT_SIZE).from_buffer(ct_buffer),
            (ctypes.c_ubyte * SK_SIZE).from_buffer(secret_key)
        )

        if result != 0:
            raise RuntimeError("HQC decapsulation failed")

        if bytes(ss) != sender_ss:
            raise RuntimeError("HQC shared secret mismatch")

        return True

    benchmark(
        "HQC decapsulation",
        decapsulate
    )

    # -----------------------------------------------
    # 9. Combined HQC + ASCON
    # -----------------------------------------------

    def combined_operation():

        combined_key = sender_ss[:ASCON_KEY_SIZE]

        encrypted = bytearray(
            len(plaintext) + ASCON_TAG_SIZE
        )

        result = ascon.ascon_encrypt_c(
            c_buffer(combined_key),
            c_buffer(nonce),
            c_buffer(aad),
            len(aad),
            c_buffer(plaintext),
            len(plaintext),
            (ctypes.c_ubyte * len(encrypted)).from_buffer(encrypted)
        )

        if result != 0:
            raise RuntimeError("Combined ASCON encryption failed")

        return True

    benchmark(
        "Combined HQC + ASCON operation",
        combined_operation
    )

    # -----------------------------------------------
    # 10. Save results
    # -----------------------------------------------

    with open(CSV_FILE, "w", newline="") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=[
                "Operation",
                "Baseline RAM (KB)",
                "Peak RAM (KB)",
                "Additional Peak RAM (KB)",
                "Time (ms)"
            ]
        )

        writer.writeheader()
        writer.writerows(results)

    print("\n" + "=" * 55)
    print("BENCHMARK COMPLETED")
    print("=" * 55)

    print(f"ASCON library size: {ascon_file_size / 1024:.2f} KB")
    print(f"HQC library size: {hqc_file_size / 1024:.2f} KB")

    print("CSV saved to:", CSV_FILE)


if __name__ == "__main__":
    main()
