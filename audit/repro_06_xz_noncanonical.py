#!/usr/bin/env python3
"""验证假设：解码器是否执行 SPEC §5 的 xz 规范性参数
（FORMAT_XZ、preset 6、check = CRC64、无 stream padding、只允许一个 stream）。

期望：check=NONE / check=CRC32 / 4 字节 padding / 双 stream 都必须判 E_DECOMP。
实际（fsec.py:195-209 不读 stream footer 的 check 类型）：预期 check 变体被接受 → FINDING；
padding / 双 stream 应被拒（unused_data 非空）→ OK。

若 check 变体被拒，则 M2 不成立。
"""
import lzma
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import fsec  # noqa: E402

PW, SALT, NONCE = "pw", bytes(32), bytes(12)
TINY = fsec.KdfParams(mem_kib=8192, time=1, lanes=1)
data = b"hello xz"


def xz(check=lzma.CHECK_CRC64):
    return lzma.compress(data, format=lzma.FORMAT_XZ, preset=6, check=check)


CASES = [
    ("canonical(crc64)", xz(), False),
    ("check=NONE", xz(lzma.CHECK_NONE), True),
    ("check=CRC32", xz(lzma.CHECK_CRC32), True),
    ("padding-4", xz() + b"\x00" * 4, True),
    ("two-streams", xz() + xz(), True),
    ("truncated", xz()[: len(xz()) // 2], True),
]

bad = 0
for name, payload, spec_reject in CASES:
    blob = fsec.encode_raw(PW, payload, fsec.COMP_XZ, TINY, SALT, NONCE)
    try:
        out = fsec.decode(PW, blob)
        got, n = "ACCEPTED", len(out)
    except fsec.FsecError as exc:
        got, n = exc.code, 0
    rejected = got != "ACCEPTED"
    ok = rejected == spec_reject
    if not ok:
        bad += 1
    print(f"{'OK  ' if ok else 'FINDING'} {name:<18} spec_reject={spec_reject!s:<5} "
          f"actual={got:<12} out={n}")

print(f"==> {'FAIL' if bad else 'PASS'} (violations={bad})")
sys.exit(1 if bad else 0)
