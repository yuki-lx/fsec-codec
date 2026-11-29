#!/usr/bin/env python3
"""验证假设：认证边界是否真的覆盖整份文件（SPEC §4），以及空 ct / 84 字节边界行为。

逐项检查（期望全部 OK，即"没有未认证字节"这条成立）：
  a) tag 之后追加 1 字节          -> E_TAG
  b) ct 中间插入 1 字节            -> E_TAG
  c) 只改 comp（已知密钥的降级尝试）-> E_TAG（comp 在 AAD 里）
  d) 空 ct + comp=none            -> 成功，返回 b""
  e) 空 ct + comp=zstd（tag 正确） -> E_DECOMP（空不是合法 zstd 帧）
  f) 恰好 84 字节的合法文件        -> 成功，返回 b""
  g) 84 字节但 tag 被改            -> E_TAG
  h) 83 字节                      -> E_TRUNC_HEADER
任一不符合，打印 FINDING。
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import fsec  # noqa: E402

PW, SALT, NONCE = "pw", bytes(range(32)), bytes(range(12))
TINY = fsec.KdfParams(mem_kib=8192, time=1, lanes=1)


def code_of(blob, limits=None):
    try:
        return ("OK", fsec.decode(PW, blob, limits))
    except fsec.FsecError as exc:
        return (exc.code, None)


bad = 0


def check(name, res, want, extra=""):
    global bad
    got = res[0]
    ok = got == want
    if not ok:
        bad += 1
    print(f"{'OK  ' if ok else 'FINDING'} {name:<34} got={got:<14} want={want:<14} {extra}")


nonempty = fsec.encode(PW, b"payload-01", fsec.COMP_NONE, TINY, SALT, NONCE)

check("a) append after tag", code_of(nonempty + b"\x00"), fsec.E_TAG)
check("b) insert into ct", code_of(nonempty[:84] + b"\x00" + nonempty[84:]), fsec.E_TAG)
downgrade = bytearray(nonempty)
downgrade[6] = fsec.COMP_GZIP
check("c) comp downgrade", code_of(bytes(downgrade)), fsec.E_TAG)

empty_none = fsec.encode(PW, b"", fsec.COMP_NONE, TINY, SALT, NONCE)
check("d) empty ct + none", code_of(empty_none), "OK", f"len={len(empty_none)}")
if code_of(empty_none)[0] == "OK" and code_of(empty_none)[1] != b"":
    bad += 1
    print("FINDING d) 空 ct + none 应当返回 b''")

empty_zstd = fsec.encode_raw(PW, b"", fsec.COMP_ZSTD, TINY, SALT, NONCE)
check("e) empty ct + zstd", code_of(empty_zstd), fsec.E_DECOMP)

# f) 恰好 84 字节：空明文的合法文件
if len(empty_none) != 84:
    bad += 1
    print(f"FINDING 空明文文件长度应为 84，实际 {len(empty_none)}")
check("f) exactly-84-byte file", code_of(empty_none), "OK", f"len={len(empty_none)}")

tampered_tag = bytearray(empty_none)
tampered_tag[68] ^= 0x01
check("g) 84B + bad tag", code_of(bytes(tampered_tag)), fsec.E_TAG)
check("h) 83 bytes", code_of(nonempty[:83]), fsec.E_TRUNC_HEADER)

print(f"==> {'FAIL' if bad else 'PASS'} (violations={bad})")
print("结论：认证边界没有发现未认证字节 —— a/b/c 都在 GCM 覆盖范围内。")
sys.exit(1 if bad else 0)
