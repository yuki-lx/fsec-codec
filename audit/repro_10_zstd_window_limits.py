#!/usr/bin/env python3
"""验证假设：Limits 完全不约束 zstd 的窗口大小 —— 既让策略可被绕过（小文件大内存），
又让 SPEC 允许的 windowLog 28..31 帧被判 E_DECOMP（合规输入被拒）。

构造一个只有 1 字节明文的合法 zstd 帧，只改 Window_Descriptor 里的 windowLog：
  - windowLog=17 (128 KiB)：基线，应成功；
  - windowLog=27 (128 MiB)：输出仍只有 1 字节，但解码器要准备 128 MiB 窗口；
    Limits(max_output=1 MiB) 对此毫无约束（输出没超）；
  - windowLog=31 (2 GiB)：zstd/RFC 8878 允许，但 libzstd 默认窗口上限约 27，
    预期被判 E_DECOMP —— 一个规范合法的文件被当成解压错误。

期望：27 被接受但峰值大涨 → FINDING（Limits 未覆盖窗口）；
      31 被拒 → FINDING（合规帧被判 E_DECOMP，跨实现分歧）。
若 31 反而成功，则只保留"窗口内存不在 Limits 里"这一半。
"""
import os
import resource
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import fsec  # noqa: E402
import zstandard as zstd  # noqa: E402

PW, SALT, NONCE = "pw", bytes(32), bytes(12)
TINY = fsec.KdfParams(mem_kib=8192, time=1, lanes=1)


def rss_mib():
    v = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return (v // 1024 if sys.platform == "darwin" else v) / 1024


def tiny_frame(window_log):
    """1 字节明文的单帧：magic + FHD + Window_Descriptor + 一个 raw block。"""
    wd = ((window_log - 10) << 3) & 0xFF
    out = bytearray(bytes.fromhex("28b52ffd"))
    out += bytes([0x00, wd])                 # FHD=0（无 content size/checksum/dict）
    v = (1 << 3) | (0 << 1) | 1              # block_type=0(raw), size=1, last=1
    out += v.to_bytes(3, "little") + b"A"
    return bytes(out)


bad = 0
print(f"python-zstandard = {zstd.__version__}")
for wl in (17, 27, 31):
    payload = tiny_frame(wl)
    blob = fsec.encode_raw(PW, payload, fsec.COMP_ZSTD, TINY, SALT, NONCE)
    before = rss_mib()
    try:
        out = fsec.decode(PW, blob, fsec.Limits(max_output=1024 * 1024))
        got, n = "ACCEPTED", len(out)
    except fsec.FsecError as exc:
        got, n = exc.code, 0
    delta = rss_mib() - before
    print(f"windowLog={wl:<3} file={len(blob)} B -> {got:<12} out={n} 峰值 +{delta:.0f} MiB")

    if wl == 27:
        if got == "ACCEPTED" and delta > 16:
            bad += 1
            print(f"FINDING: 一个 {len(blob)} 字节文件让解码器准备了约 {delta:.0f} MiB，"
                  f"而 Limits(max_output=1 MiB) 完全没约束到它")
    if wl == 31:
        if got == fsec.E_DECOMP:
            bad += 1
            print("FINDING: SPEC 允许的 windowLog=31 帧被当成 E_DECOMP；"
                  "窗口上限应该映射成 E_LIMIT（策略），而不是解压错误（格式）")
        elif got == "ACCEPTED":
            print("OK: 该构建接受 windowLog=31（说明 27 的峰值检测是本条唯一依据）")

print("说明：zstd 的实际窗口上限来自 ZstdDecompressor() 的库默认值（max_window_size=0），")
print("      fsec.py:179 没有显式设置，也不在 Limits（fsec.py:69-85）里。")
print(f"==> {'FAIL' if bad else 'PASS'} (violations={bad})")
sys.exit(1 if bad else 0)
