#!/usr/bin/env python3
"""验证假设：解码器是否执行 SPEC §5 的 zstd 规范性参数
（write_checksum=False、write_content_size=True、不使用 skippable 帧、只允许一个帧）。

期望：带 checksum 的帧、无 content size 的帧、skippable 帧前缀、双帧都必须判 E_DECOMP。
实际（fsec.py:177-193 只看"单帧 + eof + 无尾部"）：预期前三种被接受 → FINDING；
双帧和尾部垃圾应被拒 → OK。

若全部被拒，则这一条不成立，M1 只保留"文档没写清"的版本。
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import fsec  # noqa: E402
import zstandard as zstd  # noqa: E402

PW, SALT, NONCE = "pw", bytes(32), bytes(12)
TINY = fsec.KdfParams(mem_kib=8192, time=1, lanes=1)
data = b"hello zstd"


def frame(**kw):
    return zstd.ZstdCompressor(level=3, **kw).compress(data)


canonical = frame(write_checksum=False, write_content_size=True, write_dict_id=False)
checksum = frame(write_checksum=True, write_content_size=True)
no_csize = frame(write_checksum=False, write_content_size=False)
# skippable frame: magic 0x184D2A50 (LE) + 4 字节 payload 长度 + payload
skippable = bytes.fromhex("502a4d18") + (4).to_bytes(4, "little") + b"\x00" * 4

CASES = [
    ("canonical", canonical, False),
    ("with-checksum", checksum, True),
    ("no-content-size", no_csize, True),
    ("skippable-prefix", skippable + canonical, True),
    ("two-frames", canonical + canonical, True),
    ("trailing-junk", canonical + b"JUNK", True),
]

bad = 0
for name, payload, spec_reject in CASES:
    blob = fsec.encode_raw(PW, payload, fsec.COMP_ZSTD, TINY, SALT, NONCE)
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
