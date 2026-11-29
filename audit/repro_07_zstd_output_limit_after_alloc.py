#!/usr/bin/env python3
"""验证假设：zstd 的 E_LIMIT 是否在内存已经膨胀之后才判（对比 gzip 的 max_length）。

机制：gzip/xz 分支都把上限传给了库（fsec.py:214 `limit + 1`、fsec.py:200），
唯独 zstd 分支（fsec.py:182-186）是
    out += obj.decompress(data[start:end])   # 无 max_length
    if len(out) > limit: raise E_LIMIT
而 python-zstandard 的 decompressobj.decompress(data) 没有 max_length 参数，
所以一个 64 KiB 的压缩分片可以先把几百 MiB 物化出来，再被 len(out) 判超限。

构造：zstd 允许 RLE block（3 字节头 + 1 字节载荷 = 128 KiB 输出），4 字节换 131072 字节
（32768:1）。默认 400 个 block ≈ 50 MiB 输出 / 1.6 KiB 压缩数据。
期望：仍然返回 E_LIMIT（行为正确），但 ru_maxrss 峰值涨了 ~50 MiB
      （= Limits.max_output 的 50 倍）→ FINDING。

对比组：同样 50 MiB 输出的 gzip 炸弹，峰值应只涨 ~1 MiB（max_length 生效）。
"""
import os
import resource
import sys
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import fsec  # noqa: E402

PW, SALT, NONCE = "pw", bytes(32), bytes(12)
TINY = fsec.KdfParams(mem_kib=8192, time=1, lanes=1)
BLOCK = 128 * 1024


def rss_kib():
    v = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return v // 1024 if sys.platform == "darwin" else v  # Linux: KiB, macOS: bytes


def rle_zstd_frame(nblocks, window_log=17):
    """单个 zstd 帧：nblocks 个 RLE block，每块输出 128 KiB，无 content size。"""
    wd = ((window_log - 10) << 3) & 0xFF
    out = bytearray(bytes.fromhex("28b52ffd"))  # frame magic
    out += bytes([0x00, wd])                    # FHD=0（无 FCS/checksum/dict）+ 窗口描述符
    for i in range(nblocks):
        last = 1 if i == nblocks - 1 else 0
        v = (BLOCK << 3) | (1 << 1) | last       # block_type=1(RLE), block_size=128KiB
        out += v.to_bytes(3, "little") + b"\x00"
    return bytes(out)


nblocks = int(sys.argv[1]) if len(sys.argv) > 1 else 400
expected = nblocks * BLOCK
print(f"目标输出 = {expected / 1024 / 1024:.1f} MiB，Limits.max_output = 1 MiB")

bad = 0

# --- 对照组：gzip 炸弹（应当被 max_length 卡住，几乎不涨内存）
bomb_pt = b"\x00" * expected
co = zlib.compressobj(6, zlib.DEFLATED, -15)
gzbomb = (b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + co.compress(bomb_pt)
          + co.flush() + zlib.crc32(bomb_pt).to_bytes(4, "little")
          + (len(bomb_pt) & 0xFFFFFFFF).to_bytes(4, "little"))
del bomb_pt
base = rss_kib()
blob = fsec.encode_raw(PW, gzbomb, fsec.COMP_GZIP, TINY, SALT, NONCE)
try:
    fsec.decode(PW, blob, fsec.Limits(max_output=1024 * 1024))
    got = "NO-ERROR"
except fsec.FsecError as exc:
    got = exc.code
gz_delta = rss_kib() - base
print(f"gzip 对照 : {got:<12} 压缩后 {len(gzbomb)} B  峰值 +{gz_delta} KiB")

# --- 目标：zstd RLE 帧
payload = rle_zstd_frame(nblocks)
base = rss_kib()
blob = fsec.encode_raw(PW, payload, fsec.COMP_ZSTD, TINY, SALT, NONCE)
try:
    fsec.decode(PW, blob, fsec.Limits(max_output=1024 * 1024))
    got = "NO-ERROR"
except fsec.FsecError as exc:
    got = exc.code
z_delta = rss_kib() - base
print(f"zstd 目标 : {got:<12} 压缩后 {len(payload)} B  峰值 +{z_delta} KiB")

if got != fsec.E_LIMIT:
    bad += 1
    print(f"FINDING: 期望 E_LIMIT，实际 {got}")
if z_delta > 8 * 1024 and z_delta > 8 * max(gz_delta, 1):
    bad += 1
    print(f"FINDING: max_output=1 MiB 却先物化了约 {z_delta / 1024:.0f} MiB"
          f"（压缩比 {expected / max(len(payload), 1):.0f}:1，文件仅 {len(payload)} B）")
if gz_delta > 4 * 1024:
    print(f"WARN: gzip 对照也涨了 {gz_delta} KiB，说明 max_length 没按预期生效（需复核）")

print(f"==> {'FAIL' if bad else 'PASS'} (violations={bad})")
sys.exit(1 if bad else 0)
