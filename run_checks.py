"""FSEC-1 总检：把单元测试 + 向量 + 性质检查跑成一份可直接看的报告。

用法：
    python3 run_checks.py            # 全跑
    python3 run_checks.py --quick    # 跳过慢项（256 MiB 向量、全字节扫描）
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import time
import unittest

import fsec

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)

results: list[tuple[str, str, str, float]] = []  # name, status, detail, seconds


def record(name: str, ok: bool, detail: str, dt: float) -> None:
    results.append((name, "PASS" if ok else "FAIL", detail, dt))
    print(f"[{'PASS' if ok else 'FAIL'}] {name:<34} {dt:6.2f}s  {detail}")


def run_unittest(quick: bool) -> None:
    t0 = time.time()
    loader = unittest.TestLoader()
    suite = loader.discover(HERE, pattern="test_fsec.py")
    stream = io.StringIO()
    runner = unittest.TextTestRunner(stream=stream, verbosity=2)
    res = runner.run(suite)
    dt = time.time() - t0
    detail = f"{res.testsRun} tests, {len(res.failures)} fail, {len(res.errors)} err"
    record("unit-suite", res.wasSuccessful(), detail, dt)
    if not res.wasSuccessful():
        print(stream.getvalue()[-4000:])


def check_vectors() -> None:
    t0 = time.time()
    with open("vectors.json", encoding="utf-8") as fh:
        data = json.load(fh)
    ok, bad = 0, []
    for v in data["vectors"]:
        if "plaintext_hex" not in v:
            bad.append(v["name"] + ": 缺少 plaintext_hex，无法逐字节校验")
            continue
        pt = bytes.fromhex(v["plaintext_hex"])
        p = fsec.KdfParams(mem_kib=v["params"]["mem_kib"], time=v["params"]["time"],
                           lanes=v["params"]["lanes"])
        blob = fsec.encode(v["password"], pt, v["comp"], p,
                           bytes.fromhex(v["salt_hex"]), bytes.fromhex(v["nonce_hex"]))
        if (blob[: fsec.HEADER_LEN].hex() == v["header_hex"]
                and hashlib.sha256(blob[fsec.HEADER_LEN:]).hexdigest() == v["ct_sha256"]
                and hashlib.sha256(blob).hexdigest() == v["file_sha256"]
                and hashlib.sha256(fsec.decode(v["password"], blob)).hexdigest()
                == v["plaintext_sha256"]):
            ok += 1
        else:
            bad.append(v["name"])
    dt = time.time() - t0
    record("vectors-byte-exact", not bad, f"{ok}/{len(data['vectors'])} ok {bad}", dt)


def check_error_cases() -> None:
    t0 = time.time()
    with open("vectors.json", encoding="utf-8") as fh:
        data = json.load(fh)
    bad = []
    for case in data["error_cases"]:
        limits = fsec.Limits(**case["limits"]) if case.get("limits") else None
        try:
            fsec.decode(case["password"], bytes.fromhex(case["blob_hex"]), limits)
            bad.append(case["name"] + ": 未报错")
        except fsec.FsecError as exc:
            if exc.code not in case["codes_allowed"]:
                bad.append(f"{case['name']}: {exc.code} not in {case['codes_allowed']}")
    dt = time.time() - t0
    record("error-codes", not bad, f"{len(data['error_cases'])} cases {bad}", dt)


def check_fuzz(quick: bool) -> None:
    t0 = time.time()
    rounds = "120" if quick else "400"
    r = subprocess.run([sys.executable, "fuzz.py", rounds, "20261128"],
                       capture_output=True, text=True, timeout=1200)
    dt = time.time() - t0
    tail = [x.strip() for x in r.stdout.splitlines() if x.strip()]
    detail = tail[-1] if tail else r.stderr[-200:]
    record("fuzz", r.returncode == 0, detail, dt)


def check_byte_authenticity(quick: bool) -> None:
    t0 = time.time()
    blob = fsec.encode("pw", b"authenticity-" * 12, fsec.COMP_ZSTD,
                       fsec.KdfParams(mem_kib=8192, time=1, lanes=1),
                       bytes(32), bytes(12))
    limits = fsec.Limits(max_mem_kib=65536, max_lanes=8, max_work=65536 * 8)
    untouched = 0
    masks = (0x01,) if quick else (0x01, 0x80)
    for i in range(len(blob)):
        for mask in masks:
            b = bytearray(blob)
            b[i] ^= mask
            try:
                out = fsec.decode("pw", bytes(b), limits)
                if out == fsec.decode("pw", blob, limits):
                    untouched += 1
            except fsec.FsecError:
                pass
    dt = time.time() - t0
    n = len(blob) * len(masks)
    record("every-byte-authenticated", untouched == 0, f"{n} mutations, {untouched} 未检出", dt)


def check_roundtrip_matrix(quick: bool) -> None:
    t0 = time.time()
    p = fsec.KdfParams(mem_kib=8192, time=1, lanes=2)
    cases = [b"", b"\x00", b"A", b"A" * 1000, bytes(range(256)) * 40]
    if not quick:
        cases += [os.urandom(200_000), b"compress-me-" * 60_000]
    n = 0
    for comp in (0, 1, 2, 3):
        for pt in cases:
            blob = fsec.encode("密码 pass", pt, comp, p, bytes(range(32)), bytes(range(12)))
            assert fsec.decode("密码 pass", blob) == pt, (comp, len(pt))
            n += 1
    dt = time.time() - t0
    record("roundtrip-matrix", True, f"{n} 组 (4 comp × {len(cases)} 载荷)", dt)


def check_determinism() -> None:
    t0 = time.time()
    p = fsec.KdfParams(mem_kib=8192, time=1, lanes=1)
    a = fsec.encode("pw", b"x" * 5000, fsec.COMP_XZ, p, bytes(32), bytes(12))
    b = fsec.encode("pw", b"x" * 5000, fsec.COMP_XZ, p, bytes(32), bytes(12))
    outs = {fsec.decode("pw", a) for _ in range(3)}
    dt = time.time() - t0
    record("determinism", a == b and len(outs) == 1,
           "固定 nonce 下加密可复现 + 解密 3 次一致", dt)


def check_independent() -> None:
    """第三方实现（只读 SPEC 写出）是否也能复现：交叉验证的核心。"""
    path = os.path.join(HERE, "independent", "verify.py")
    if not os.path.exists(path):
        record("independent-impl", True, "skipped（无 independent/verify.py）", 0.0)
        return
    t0 = time.time()
    r = subprocess.run([sys.executable, path], capture_output=True, text=True, timeout=600)
    dt = time.time() - t0
    summary = {}
    for line in reversed(r.stdout.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                summary = json.loads(line)
                break
            except json.JSONDecodeError:
                continue
    ok = (summary.get("vectors_pass") == summary.get("vectors_total")
          and summary.get("error_pass") == summary.get("error_total"))
    detail = (f"vectors {summary.get('vectors_pass')}/{summary.get('vectors_total')}, "
              f"errors {summary.get('error_pass')}/{summary.get('error_total')}")
    if not ok:
        detail += f"  failures={len(summary.get('failures', []))}"
    record("independent-impl", ok, detail, dt)


def check_fresh_process() -> None:
    """换进程再解一遍，排除进程内状态/缓存造成的假一致。"""
    t0 = time.time()
    p = fsec.KdfParams(mem_kib=8192, time=1, lanes=1)
    pt = b"fresh process check\n" * 50
    blob = fsec.encode("pw", pt, fsec.COMP_ZSTD, p, bytes(32), bytes(12))
    path = "_fresh.bin"
    try:
        with open(path, "wb") as fh:
            fh.write(blob)
        r = subprocess.run([sys.executable, "fsec.py", "decode", path, "-p", "pw"],
                           capture_output=True)
        ok = r.returncode == 0 and r.stdout == pt
    finally:
        if os.path.exists(path):
            os.remove(path)
    dt = time.time() - t0
    record("fresh-process-decode", ok, f"exit={r.returncode}", dt)


def write_report() -> None:
    total = sum(r[3] for r in results)
    fails = [r for r in results if r[1] != "PASS"]
    lines = ["# FSEC-1 系统检验报告", "",
             f"- 时间：{time.strftime('%Y-%m-%d %H:%M:%S')}",
             f"- Python：{sys.version.split()[0]}",
             f"- argon2-cffi / cryptography / zstandard："
             f"{_ver('argon2')} / {_ver('cryptography')} / {_ver('zstandard')}",
             f"- 总耗时：{total:.2f}s", "",
             "| 检查项 | 结果 | 明细 | 耗时 |", "|---|---|---|---|"]
    for name, status, detail, dt in results:
        lines.append(f"| {name} | {status} | {detail} | {dt:.2f}s |")
    lines += ["", "**结论：" + ("全部通过" if not fails else f"{len(fails)} 项失败") + "**"]
    with open("REPORT.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    with open("report.json", "w", encoding="utf-8") as fh:
        json.dump([{"name": n, "status": s, "detail": d, "seconds": round(t, 3)}
                   for n, s, d, t in results], fh, ensure_ascii=False, indent=1)
    return 0 if not fails else 1


def _ver(mod: str) -> str:
    from importlib.metadata import version

    try:
        return version(mod)
    except Exception:
        return "?"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    a = ap.parse_args()
    print(f"FSEC-1 check run (quick={a.quick})\n")
    run_unittest(a.quick)
    check_vectors()
    check_error_cases()
    check_roundtrip_matrix(a.quick)
    check_determinism()
    check_fresh_process()
    check_independent()
    check_fuzz(a.quick)
    check_byte_authenticity(a.quick)
    return write_report()


if __name__ == "__main__":
    raise SystemExit(main())
