#!/usr/bin/env python3
"""验证假设：一个完全符合 SPEC §2 的头部（mem_kib>=8、lanes 1..255、time>=1）
会不会让 decode() 抛出非 FsecError 的异常。

机制：Argon2 要求 memory_cost >= 8 * parallelism（RFC 9106 / ARGON2_MEMORY_TOO_LITTLE）。
SPEC §2 只分别约束 mem_kib>=8 与 lanes<=255，没有 8*lanes 的联合约束；
fsec.py:123-128 也只做单字段校验，derive_key（fsec.py:153-162）没有 try/except。
所以 mem_kib=8、lanes=2（格式合法、策略合法、零成本）预期会抛
argon2.exceptions.HashingError（不同版本可能是 ValueError），绝不是 FsecError。

期望：所有用例都返回 FsecError（E_TAG 或 E_PARAMS）。
若出现 FINDING：违反 SPEC §6「或抛出同一个错误码」的契约；
调用方 except FsecError 会崩；CLI 出 traceback、退出码 1 而不是 3。
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import fsec  # noqa: E402

PW, SALT, NONCE = "pw", bytes(range(32)), bytes(range(12))


def header(mem_kib, time, lanes, threads=0):
    return fsec._HDR.pack(
        fsec.MAGIC, fsec.VERSION, 0, fsec.COMP_NONE, fsec.KDF_ARGON2ID,
        mem_kib, time, lanes, threads, 32, fsec.ARGON2_VERSION, fsec.ARGON2_TYPE_ID,
        b"\x00\x00\x00", SALT, NONCE, b"\x00" * 16)


# (mem_kib, lanes)：按 SPEC §2 全部合法；按 Argon2 约束，合法的只有 mem >= 8*lanes 的组合
CASES = [(8, 1), (8, 2), (8, 4), (8, 8), (16, 2), (64, 8), (8, 9)]

bad = 0
for mem, lanes in CASES:
    legal_argon2 = mem >= 8 * lanes
    blob = header(mem, 1, lanes)  # 正好 84 字节，无 ct
    try:
        fsec.decode(PW, blob)
        got, detail = "NO-ERROR", ""
    except fsec.FsecError as exc:
        got, detail = exc.code, exc.detail
    except Exception as exc:  # noqa: BLE001 —— 这正是要找的东西
        got = f"{type(exc).__module__}.{type(exc).__name__}"
        detail = str(exc)[:80]
    good = got in (fsec.E_TAG, fsec.E_PARAMS, fsec.E_LIMIT)
    if not good:
        bad += 1
    print(f"{'OK  ' if good else 'FINDING'} mem={mem:<4} lanes={lanes:<3} "
          f"argon2-legal={legal_argon2!s:<5} -> {got} {detail}")

print(f"==> {'FAIL' if bad else 'PASS'} (non-FsecError cases={bad})")
if bad:
    print("说明：这是零 KDF 成本、无需密码即可触发的路径（m=8*lanes 的检查在 C 库里，"
          "晚于全部 FSEC 头部校验）。修法：parse_header 增加 "
          "`if mem_kib < 8 * lanes: raise FsecError(E_PARAMS, ...)`，"
          "并对 derive_key 的 argon2 异常做兜底。")
sys.exit(1 if bad else 0)
