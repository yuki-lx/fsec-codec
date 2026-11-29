"""结构化模糊测试：任何畸形输入只允许变成 FsecError，不允许崩溃/静默成功。

用法：python3 fuzz.py [轮数] [随机种子]
退出码 0 = 没有出现非预期异常，且没有“篡改后仍返回明文”。
"""

from __future__ import annotations

import os
import random
import sys
import time

import fsec

P = fsec.KdfParams(mem_kib=8192, time=1, lanes=1)
# 收紧策略，模糊测试才不会因为随机头跑出慢 KDF
LIMITS = fsec.Limits(max_mem_kib=16384, max_lanes=4, max_work=16384 * 4,
                     max_output=4 * 1024 * 1024)


def corpus() -> list[bytes]:
    out = []
    for comp in (0, 1, 2, 3):
        for pt in (b"", b"x", b"payload" * 40, bytes(range(256)) * 6):
            out.append(fsec.encode("pw", pt, comp, P, bytes(range(32)), bytes(range(12))))
    return out


def mutate(rng: random.Random, blob: bytes) -> bytes:
    b = bytearray(blob)
    op = rng.choices(
        ["flip", "trunc", "append", "splice", "crop", "header_rand", "zero_run", "swap"],
        weights=[30, 15, 10, 10, 10, 15, 5, 5],
    )[0]
    if not b:
        return b""
    if op == "flip":
        for _ in range(rng.randint(1, 4)):
            i = rng.randrange(len(b))
            b[i] ^= 1 << rng.randrange(8)
    elif op == "trunc":
        b = b[: rng.randrange(len(b) + 1)]
    elif op == "append":
        b += os.urandom(rng.randint(1, 16))
    elif op == "crop":
        i = rng.randrange(len(b))
        b = b[:i] + b[i + rng.randint(1, 8):]
    elif op == "splice":
        other = rng.choice(corpus())
        i, j = sorted((rng.randrange(len(b)), rng.randrange(len(b))))
        b = b[:i] + bytearray(other[: rng.randint(0, len(other))]) + b[j:]
    elif op == "swap":
        i, j = rng.randrange(len(b)), rng.randrange(len(b))
        b[i], b[j] = b[j], b[i]
    elif op == "zero_run":
        i = rng.randrange(len(b))
        b[i:i + rng.randint(1, 8)] = b"\x00" * min(len(b) - i, rng.randint(1, 8))
    else:  # header_rand：直接重写头部字段
        if len(b) >= fsec.HEADER_LEN:
            field = rng.choice([(4, 1), (5, 1), (6, 1), (7, 1), (8, 4), (12, 4),
                                (16, 1), (17, 1), (18, 1), (19, 1), (20, 1), (21, 3)])
            off, size = field
            b[off:off + size] = os.urandom(size)
    return bytes(b)


def main() -> int:
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 500
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 20261128
    rng = random.Random(seed)
    src = corpus()
    unexpected: list[tuple[str, str]] = []
    leaked = 0
    t0 = time.time()
    for n in range(rounds):
        blob = mutate(rng, rng.choice(src))
        try:
            out = fsec.decode("pw", blob, LIMITS)
        except fsec.FsecError:
            continue
        except Exception as exc:  # noqa: BLE001 —— 正是要找的“非预期异常”
            unexpected.append((type(exc).__name__, str(exc)[:120]))
            continue
        # 解码成功只能是“畸形但恰好合法”的情况：此时必须与原始明文一致，
        # 否则就是认证被绕过。
        if out not in (b"", b"x", b"payload" * 40, bytes(range(256)) * 6):
            leaked += 1
    dt = time.time() - t0
    print(f"fuzz: {rounds} rounds in {dt:.1f}s (seed={seed})")
    print(f"  unexpected exceptions: {len(unexpected)}")
    for name, msg in unexpected[:10]:
        print(f"    {name}: {msg}")
    print(f"  auth-bypass (返回陌生明文): {leaked}")
    ok = not unexpected and leaked == 0
    print("  RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
