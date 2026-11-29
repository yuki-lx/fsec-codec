#!/usr/bin/env python3
"""验证假设：SPEC §7 的默认策略（mem_kib<=1 GiB、mem_kib*time<=16 GiB·次）
是否足以防止"一个 84 字节文件拖死解码器"。

做法：构造一个 84 字节、完全合法、完全落在 §7 默认上限内的头，
      它不需要密码、不需要 tag 正确，就会先跑完整个 Argon2：
   A) mem_kib = 1048576, time = 16, lanes = 1  -> 恰好 16 GiB·次（1 GiB 内存 + 16 遍）
   B) mem_kib = 8,       time = 2097152, lanes=1 -> 同样 16 GiB·次（1 MiB 内存 + 200 万遍）
B 说明 `mem_kib * time` 这个成本模型偏向"极小内存 + 极大 time"，攻击者可以用几乎
零内存换取满额 CPU。

默认 SKIP（A 需要 ~1.1 GiB 空闲内存）。加 --heavy 才跑。
期望：A 在手机上需要数十秒 / 1 GiB 峰值，B 需要数秒以上 —— 都在规范允许范围内。
"""
import os
import resource
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import fsec  # noqa: E402

PW, SALT, NONCE = "pw", bytes(range(32)), bytes(range(12))


def rss_mib():
    v = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return (v // 1024 if sys.platform == "darwin" else v) / 1024


def header(mem_kib, time_cost, lanes=1):
    return fsec._HDR.pack(
        fsec.MAGIC, fsec.VERSION, 0, fsec.COMP_NONE, fsec.KDF_ARGON2ID,
        mem_kib, time_cost, lanes, 0, 32, fsec.ARGON2_VERSION, fsec.ARGON2_TYPE_ID,
        b"\x00\x00\x00", SALT, NONCE, b"\x00" * 16)


def run(label, mem_kib, time_cost):
    work = mem_kib * time_cost
    blob = header(mem_kib, time_cost)          # 正好 84 字节
    assert len(blob) == 84
    before = rss_mib()
    t0 = time.perf_counter()
    try:
        fsec.decode(PW, blob)
        got = "NO-ERROR"
    except fsec.FsecError as exc:
        got = exc.code
    except Exception as exc:  # noqa: BLE001
        got = f"{type(exc).__name__}"
    dt = time.perf_counter() - t0
    print(f"{label}: mem={mem_kib} KiB time={time_cost} lanes=1 "
          f"work={work} (max_work={fsec.Limits.max_work}) "
          f"-> {got}  {dt:.2f}s  峰值 +{rss_mib() - before:.0f} MiB")
    return dt


if "--heavy" not in sys.argv:
    print("SKIP: 默认不跑（A 需要 ~1.1 GiB 空闲内存）。用 `--heavy` 运行。")
    print("     预期：A 耗时数十秒、峰值 ~1 GiB；B 耗时数秒、峰值 ~1 MiB。")
    sys.exit(0)

fsec.parse_header(header(1048576, 16))  # 先确认策略放行（不跑 KDF）
print("parse_header 已放行 A 头（说明它落在 §7 默认策略内）")
dt_a = run("A 大内存", 1024 * 1024, 16)
dt_b = run("B 大 time", 8, 2097152)

print("==> FINDING: 上述两个 84 字节文件都在 §7 默认策略内被接受并消耗了 KDF")
print(f"    单个文件 CPU 成本 A={dt_a:.1f}s B={dt_b:.1f}s；无认证、可并发重复触发。")
print("    建议：单独限制 max_time（如 64）与每调用方预算；移动端默认收到 64-256 MiB。")
sys.exit(0)
