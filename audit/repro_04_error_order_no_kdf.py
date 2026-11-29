#!/usr/bin/env python3
"""验证假设：SPEC §6 的错误码优先级是否成立，且头部校验失败时没有消耗 KDF。

做法：
 1) 构造同时含多个错误的 84 字节头，检查返回的是优先级最高的码；
 2) 把 mem_kib 设成 1 GiB（1_048_576）这种"合法但极贵"的值，再叠加一个非法字段，
    若实现先跑 KDF 再校验，这里会耗时 ~1 s 量级；正确实现应 <50 ms；
 3) 直接对 1 GiB 参数的合法头调用 parse_header，证明它不消耗 KDF。

期望：全部 OK。任一 FINDING 说明 §6 的顺序或"KDF 前完成校验"被破坏。
"""
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import fsec  # noqa: E402

PW, SALT, NONCE = "pw", bytes(range(32)), bytes(range(12))
TINY = fsec.KdfParams(mem_kib=8192, time=1, lanes=1)
base = bytearray(fsec.encode(PW, b"x", fsec.COMP_NONE, TINY, SALT, NONCE))


def mutate(**kw):
    b = bytearray(base)
    if "magic" in kw:
        b[0:4] = kw["magic"]
    if "ver" in kw:
        b[4] = kw["ver"]
    if "flags" in kw:
        b[5] = kw["flags"]
    if "comp" in kw:
        b[6] = kw["comp"]
    if "kdf" in kw:
        b[7] = kw["kdf"]
    if "mem" in kw:
        b[8:12] = kw["mem"].to_bytes(4, "little")
    if "time" in kw:
        b[12:16] = kw["time"].to_bytes(4, "little")
    if "lanes" in kw:
        b[16] = kw["lanes"]
    if "reserved" in kw:
        b[21:24] = kw["reserved"]
    return bytes(b)


CASES = [
    ("magic+ver+flags+comp+kdf+mem3g", dict(magic=b"XXXX", ver=9, flags=1, comp=9,
                                           kdf=9, mem=3 * 1024 * 1024), fsec.E_MAGIC),
    ("ver+comp+kdf+mem3g", dict(ver=9, comp=9, kdf=9, mem=3 * 1024 * 1024), fsec.E_VERSION),
    ("flags+comp+kdf", dict(flags=0xFF, comp=9, kdf=9), fsec.E_FLAGS),
    ("comp+kdf+mem3g", dict(comp=9, kdf=9, mem=3 * 1024 * 1024), fsec.E_COMP),
    ("kdf+mem3g", dict(kdf=9, mem=3 * 1024 * 1024), fsec.E_KDF),
    ("lanes0+mem3g", dict(lanes=0, mem=3 * 1024 * 1024), fsec.E_PARAMS),
    ("time0+mem3g", dict(time=0, mem=3 * 1024 * 1024), fsec.E_PARAMS),
    ("reserved+mem3g", dict(reserved=b"\xff\x00\x00", mem=3 * 1024 * 1024), fsec.E_PARAMS),
    ("mem5g(format)+lanes0", dict(mem=5 * 1024 * 1024, lanes=0), fsec.E_PARAMS),
    ("mem3g(policy) only", dict(mem=3 * 1024 * 1024), fsec.E_LIMIT),
    # 关键：合法但极贵（1 GiB）的 KDF 参数 + 非法 kdf；若先跑 KDF 会明显变慢
    ("mem1g+time1+kdf9", dict(mem=1024 * 1024, time=1, kdf=9), fsec.E_KDF),
]

bad = 0
for name, patch, want in CASES:
    t0 = time.perf_counter()
    try:
        fsec.decode(PW, mutate(**patch))
        got = "NO-ERROR"
    except fsec.FsecError as exc:
        got = exc.code
    dt = time.perf_counter() - t0
    fast = dt < 0.050
    ok = got == want and fast
    if not ok:
        bad += 1
    print(f"{'OK  ' if ok else 'FINDING'} {name:<32} code={got:<14} want={want:<14} "
          f"{dt * 1000:7.2f} ms{'  <-- 疑似跑了 KDF' if not fast else ''}")

# 直接证明 parse_header 不跑 KDF
hdr = mutate(mem=1024 * 1024, time=1, lanes=1)
t0 = time.perf_counter()
fsec.parse_header(hdr)
dt = time.perf_counter() - t0
ok = dt < 0.050
if not ok:
    bad += 1
print(f"{'OK  ' if ok else 'FINDING'} parse_header(1GiB 参数) 不跑 KDF: {dt * 1000:.2f} ms")

print(f"==> {'FAIL' if bad else 'PASS'} (violations={bad})")
sys.exit(1 if bad else 0)
