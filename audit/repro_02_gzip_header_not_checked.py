#!/usr/bin/env python3
"""验证假设：解码器是否执行了 SPEC §5 对 gzip 头的要求
（"10 字节头 MUST 恰为 1f 8b 08 00 00 00 00 00 00 03"）。

期望：FLG != 0（FNAME/FHCRC）、MTIME != 0、XFL != 0、OS != 3 的 gzip 成员
都必须被判 E_DECOMP。
实际（fsec.py:211-223 只调 zlib.decompressobj(31)，一个头字节都不看）：
预期全部被"正常解密"，即 FINDING；而 multi-member / 尾部垃圾应当被拒（这部分应 OK）。

若全部被拒，则 H3 不成立，只需看 multi-member 一行。
"""
import os
import struct
import sys
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import fsec  # noqa: E402

PW, SALT, NONCE = "pw", bytes(32), bytes(12)
TINY = fsec.KdfParams(mem_kib=8192, time=1, lanes=1)


def gz(data, *, flg=0, mtime=0, xfl=0, os_byte=3, fname=b""):
    """手写一个 gzip 成员，所有头字段可控。"""
    h = b"\x1f\x8b\x08" + bytes([flg]) + struct.pack("<L", mtime) + bytes([xfl, os_byte])
    if flg & 0x08:
        h += fname + b"\x00"
    co = zlib.compressobj(6, zlib.DEFLATED, -15)  # raw deflate
    body = co.compress(data) + co.flush()
    return h + body + struct.pack("<LL", zlib.crc32(data) & 0xFFFFFFFF,
                                  len(data) & 0xFFFFFFFF)


def attempt(name, payload, spec_must_reject):
    blob = fsec.encode_raw(PW, payload, fsec.COMP_GZIP, TINY, SALT, NONCE)
    try:
        out = fsec.decode(PW, blob)
        code, n = "ACCEPTED", len(out)
    except fsec.FsecError as exc:
        code, n = exc.code, 0
    rejected = code != "ACCEPTED"
    ok = rejected == spec_must_reject
    print(f"{'OK  ' if ok else 'FINDING'} {name:<22} spec_reject={spec_must_reject!s:<5} "
          f"actual={code:<12} out={n}")
    return 0 if ok else 1


bad = 0
data = b"hello gzip"
bad += attempt("canonical(os=3)", gz(data), False)
bad += attempt("os=0x0b(windows)", gz(data, os_byte=0x0B), True)
bad += attempt("mtime!=0", gz(data, mtime=1234567), True)
bad += attempt("xfl=2", gz(data, xfl=2), True)
bad += attempt("flg=FNAME", gz(data, flg=0x08, fname=b"x"), True)
bad += attempt("multi-member", gz(data) + gz(data), True)
bad += attempt("trailing-junk", gz(data) + b"JUNK", True)

print(f"==> {'FAIL' if bad else 'PASS'} (violations={bad})")
sys.exit(1 if bad else 0)
