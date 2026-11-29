#!/usr/bin/env python3
"""验证假设：comp=3 的 gzip 10 字节头是否跨平台稳定符合 SPEC §5 的 ...00 03。

期望（若实现真的符合规范）：任何平台上 fsec._compress(COMP_GZIP, ...) 都以
    1f8b0800000000000003 开头。
机制：fsec.py:257 用 gzip.compress(data, compresslevel=6, mtime=0)；
CPython 3.11+ 在 mtime == 0 时特判改走 zlib.compress(data, level, wbits=31)
（见 /usr/lib/python3.12/gzip.py:609-612），gzip 头里的 OS 字节由 zlib 的
编译期 OS_CODE 决定：Unix=0x03、Windows=0x0b/0x00。
所以：Linux 上 OK，Windows 上 FINDING。

若在 Windows 上打印 FINDING，即同时证实：
  (a) 编码器违反 SPEC §5 的 MUST；
  (b) test_fsec.py:255 在该平台变红；
  (c) vectors.json 里两个 gzip 向量的 ct/file sha256 在该平台不可复现（§8 破功）。
"""
import os
import platform
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import fsec  # noqa: E402

SPEC = "1f8b0800000000000003"
print(f"platform = {platform.platform()}   python = {sys.version.split()[0]}")

gz = fsec._compress(fsec.COMP_GZIP, b"x")
print(f"encoder gzip header = {gz[:10].hex()}")
print(f"SPEC §5 requires    = {SPEC}")
print(f"OS byte (index 9)   = 0x{gz[9]:02x}")

bad = 0
if gz[:10].hex() == SPEC:
    print("OK: 本平台编码器符合 SPEC §5（zlib OS_CODE=0x03，Unix）")
else:
    bad += 1
    print("FINDING: 编码器 gzip 头 != SPEC §5；本平台产出的 comp=3 文件不被严格实现接受，"
          "vectors.json 的 gzip 向量也不可复现")

# 在 Linux 上无法直接观察 Windows 产物，这里显式构造该平台会得到的头，演示失败模式。
win = bytes.fromhex("1f8b080000000000000b")
print(f"Windows(zlib OS_CODE=0x0b) 会产出的头 = {win.hex()}")
print(f"  它符合 SPEC §5 吗？{win.hex() == SPEC}  -> 合规解码器必须拒绝这些文件")
if win.hex() != SPEC:
    print("FINDING: 同一明文在 Unix/Windows 上产出不同的合法文件字节（comp=3 跨平台不确定）")

# 随包测试里的硬断言（test_fsec.py:255）
try:
    import test_fsec
    res = unittest.TextTestRunner(
        verbosity=0, stream=open(os.devnull, "w")
    ).run(unittest.TestLoader().loadTestsFromName(
        "test_fsec.TestDeterminism.test_gzip_and_zstd_frames_are_canonical"))
    print(f"shipped test_gzip_and_zstd_frames_are_canonical passes = {res.wasSuccessful()}")
    if not res.wasSuccessful():
        bad += 1
        print("FINDING: 随包测试在本平台为红（test_fsec.py:255 断言的是 SPEC 的 00 03）")
except Exception as exc:  # pragma: no cover
    print(f"WARN: 无法运行随包测试：{exc!r}")

print(f"==> {'FAIL' if bad else 'PASS'} (bad={bad})")
sys.exit(1 if bad else 0)
