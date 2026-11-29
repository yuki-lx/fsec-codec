# FSEC-1 参考实现 + 测试套件 对抗性审计

审计对象：`SPEC.md` / `fsec.py` / `test_fsec.py` / `gen_vectors.py` / `vectors.json` / `run_checks.py`
产出目录：`audit/`（未修改任何被审计文件）
日期：2026-11-28

---

## 0. 结论摘要

**未发现 Critical。发现 2 个 High、8 个 Medium、4 个 Low、若干 Info。**

两个 High 都不是"内存破坏 / 认证绕过"，而是**契约级缺陷**：

* **H-1**：一个完全符合 SPEC §2 的头部（`mem_kib=8, lanes≥2`）会让 `decode()` 抛出
  **非 `FsecError`** 的 `argon2.exceptions.HashingError`。这违反 §6 的核心契约
  （"或抛出同一个错误码"），零成本、无需密码即可触发，调用方 `except FsecError` 直接崩。
  根因是 §2 只分别约束 `mem_kib≥8` 和 `lanes≤255`，没有 Argon2 的联合约束 `mem ≥ 8·lanes`。
* **H-2**：`comp=3`(gzip) 的 10 字节头**跨平台不确定**。SPEC §5 把它钉死为 `…00 03`，
  但 `fsec.py:257` 用 `gzip.compress(mtime=0)`，CPython 3.11+ 在 `mtime==0` 时改走
  `zlib.compress(wbits=31)`，OS 字节来自 zlib 的**编译期** `OS_CODE`（Unix=0x03、Windows=0x0b）。
  于是：Linux 上测试全绿，Windows 上 `test_fsec.py:255` 变红，且该平台产出的 gzip 向量
  与 `vectors.json` 不一致（§8 破功），任何严格实现都会拒绝这些文件。

三个"文档说 A、代码做 B"的地方（M-1/M-2/M-3）本质相同：
**§5 说"解码器 MUST 只接受规范参数产出的位流"，但解码器只做了"单帧 + 无尾部"的结构校验**，
gzip 头字节、zstd 的 checksum/content-size/skippable、xz 的 check 类型全都没验。

---

## 1. 验证方法与状态说明

本会话的 bash 被平台策略锁死（无可用 sandbox 后端，审批被自动拒绝），**无法执行任何 Python**。
因此本报告采用两条独立证据链，每条发现都标注了状态：

| 标记 | 含义 |
|---|---|
| **【静态确认】** | 只靠读 `fsec.py` 与 CPython/zlib 源码即可确定，不依赖运行 |
| **【待脚本确认】** | 机制已从代码确定，但具体数值/异常类型需运行 `audit/repro_XX.py` 回填 |

`audit/` 下每个脚本只验一个假设，打印 `OK:` / `FINDING:`，1 分钟内结束：

```sh
cd .
python3 audit/repro_03_argon2_mem_lt_8lanes.py     # 单条
sh audit/run_all.sh                                # 全部（repro_08 默认 SKIP）
HEAVY=1 sh audit/run_all.sh                        # 连"1 GiB KDF"一起跑
```

---

## 2. 发现列表

| ID | 严重度 | 类型 | 一句话 | 位置 | 脚本 |
|---|---|---|---|---|---|
| H-1 | **High** | 真 bug + 规范缺陷 | `mem_kib=8, lanes≥2` 触发非 `FsecError` 异常 | `fsec.py:123-128`, `fsec.py:153-162` | repro_03 |
| H-2 | **High** | 真 bug（跨平台） | gzip 头 OS 字节随平台变，违反 §5 的硬编码 | `fsec.py:256-257`, `SPEC.md:85-86` | repro_01 |
| M-1 | Medium | 真 bug（规范未实现） | gzip 10 字节头完全没校验 | `fsec.py:211-223` | repro_02 |
| M-2 | Medium | 真 bug（规范未实现） | zstd 的 checksum / content-size / skippable 未校验 | `fsec.py:177-193` | repro_05 |
| M-3 | Medium | 真 bug（规范未实现） | xz 的 check 类型未校验（NONE/CRC32 也接受） | `fsec.py:195-209` | repro_06 |
| M-4 | Medium | 真 bug（DoS） | zstd 单次 `decompress` 无上限，`E_LIMIT` 在内存膨胀后 | `fsec.py:182-186` | repro_07 |
| M-5 | Medium | 真 bug + 策略绕过 | zstd 窗口不受 `Limits` 约束；windowLog 31 合法帧被判 `E_DECOMP` | `fsec.py:179`, `fsec.py:69-85` | repro_10 |
| M-6 | Medium | 规范设计 + 默认值 | §7 默认策略内，84 字节文件仍可吃 1 GiB + 数十秒 | `fsec.py:73-85`, `SPEC.md:110-115` | repro_08 |
| M-7 | Medium | 测试质量 | 2 个向量被单测与 `run_checks` 双重跳过，§8 未真正执行 | `test_fsec.py:97-100`, `run_checks.py:52-54` | repro_09 |
| M-8 | Medium | 测试质量 | 向量"自证"：无 RFC 9106/5869 外部锚点 | `gen_vectors.py:42`, `test_fsec.py:103-108` | repro_09 |
| L-1 | Low | 可移植性 | `gzip.compress(mtime=)` 需 Python ≥ 3.11 | `fsec.py:257` | 见正文 |
| L-2 | Low | 接口一致性 | `info` 把"策略超限"报成 `INVALID E_LIMIT`，且不吃 `--max-mem-kib` | `fsec.py:306-320` | 见正文 |
| L-3 | Low | 资源 | `decode` 一次性 `read()` 整个文件，`max_ct=64 GiB` 形同虚设 | `fsec.py:233`, `fsec.py:284-286` | 见正文 |
| L-4 | Low | 测试质量 | `assertIn(code, codes_allowed)` 比 `assertEqual` 弱 | `test_fsec.py:116` | 见正文 |
| I-1 | Info | 测试数据 | 7 个向量共用同一 (key, nonce)，演示了 GCM 致命误用 | `gen_vectors.py:17-18` | repro_09 |
| I-2 | Info | 冗余字段 | `threads` 只做校验、不参与 KDF | `fsec.py:129-130` | — |
| I-3 | Info | 死代码 | `_decompress` 末尾的 `E_COMP` 兜底不可达 | `fsec.py:225` | — |
| I-4 | Info | 健壮性 | 无 `struct.Struct.size == 84` 自检 | `fsec.py:34` | — |
| I-5 | Info | 错误处理 | `except Exception → E_TAG` 会掩盖将来的编程错误 | `fsec.py:236-237` | — |
| I-6 | Info | 接口 | 含孤立代理项的 `password` 抛 `UnicodeEncodeError` | `fsec.py:151` | — |

---

## 3. High

### H-1 `mem_kib=8, lanes≥2` 触发非 `FsecError` 异常（契约破坏）

**位置**：`fsec.py:123-128`（参数校验）、`fsec.py:153-162`（`hash_secret_raw`）、
`SPEC.md:32-34`（字段范围）、`SPEC.md:89-108`（§6 契约）
**状态**：【静态确认】机制 / 【待脚本确认】异常的确切类型

**问题**：Argon2 要求 `memory_cost ≥ 8 · parallelism`（RFC 9106，否则
`ARGON2_MEMORY_TOO_LITTLE`）。SPEC §2 只分别要求 `mem_kib ∈ [8, 4 GiB]`、
`lanes ∈ [1, 255]`，**没有联合约束**；`parse_header` 也没有。于是：

```python
# 84 字节，全部字段按 SPEC §2 合法；策略上限也全过（mem 8 ≤ 1 GiB，lanes 8 ≤ 64，work 8 ≤ 16 GiB·次）
fsec._HDR.pack(b"FSEC", 1, 0, 0, 1, 8, 1, 8, 0, 32, 0x13, 0x02, b"\0\0\0",
               bytes(32), bytes(12), bytes(16))
fsec.decode("pw", blob)   # 期望 E_TAG（tag 全 0 必然认证失败），实际抛 HashingError
```

**预期实际**（repro_03）：`(8,1)` → `E_TAG`；`(8,2)`、`(8,4)`、`(8,8)`、`(8,9)` →
`argon2.exceptions.HashingError: Memory cost is too small`。`(8,1)` 是分界点，因为
`8·1 = 8 ≤ 8`。

**影响**：
1. 违反 §6「或抛出同一个错误码」——错误码是接口契约的一部分，这条路径给出的是库异常；
2. 任何 `except FsecError` 的调用方直接崩；CLI（`fsec.py:323-327`）只捕 `FsecError`，
   会打 traceback、退出码 1 而不是 3；
3. 零 KDF 成本、无需密码、无需正确 tag → 纯攻击者可控输入；
4. 它同时暴露**规范缺陷**：§2 的字段范围与 Argon2 的约束不相容，规范在数学上不可满足。

**为什么现有测试没抓到**：`TINY = KdfParams(mem_kib=8192, time=1, lanes=1)`（`test_fsec.py:18`），
`mem` 远大于 `8·lanes`，所有测试都绕开了这个区域。

**建议修法**（两处都改）：
```python
# fsec.py，E_PARAMS 段内，紧跟 lanes 检查之后
if mem_kib < 8 * lanes:
    raise FsecError(E_PARAMS, f"mem_kib={mem_kib} < 8*lanes={8 * lanes}")
```
并在 SPEC §2 的 `mem_kib` 行补一句「且 MUST ≥ 8 × lanes」；同时给 `derive_key`
加 `try/except` 把任何 Argon2 错误映射成 `E_PARAMS`，防止未来出现别的未覆盖约束。

---

### H-2 gzip 头 OS 字节跨平台不确定，SPEC §5 的硬编码无法普遍满足

**位置**：`fsec.py:256-257`、`SPEC.md:85-86`、`test_fsec.py:255`
**状态**：【静态确认】（已读到 CPython 3.12 `gzip.py:609-612` 的源码）

**问题链**：

1. `fsec.py:257`：`gzip.compress(data, compresslevel=6, mtime=0)`
2. CPython `gzip.py:602-612`：
   ```python
   def compress(data, compresslevel=..., *, mtime=None):
       if mtime == 0:
           # Use zlib as it creates the header with 0 mtime by default.
           return zlib.compress(data, level=compresslevel, wbits=31)
   ```
3. `zlib.compress(..., wbits=31)` 自己写 gzip 头，OS 字节 = zlib 编译期的 `OS_CODE`：
   **Unix/macOS = 0x03，Windows = 0x0b**（部分构建 0x00）。
4. SPEC §5 要求头**恰好**是 `1f 8b 08 00 00 00 00 00 00 03`（`SPEC.md:85-86`）。

所以：**Linux 上恰好对上（这是巧合，不是设计），Windows 上必然违反自身的 MUST。**

**影响**：
1. `test_fsec.py:255` 的 `assertEqual(gz[:10].hex(), "1f8b0800000000000003")` 在 Windows
   上失败 → 随包测试在 Windows 直接红；
2. Windows 产出的 `text-gzip` / `incompressible-32k-gzip` 两个向量，`file_sha256`
   与 `vectors.json` 不同 → 违反 §8「任何实现必须能对每个向量复算出完全相同的这些值」；
3. 严格按 §5 校验头的第三方实现会**拒绝** Windows 产出的所有 `comp=3` 文件 →
   跨平台文件交换直接坏掉。而本项目自己的解码器不校验头（M-1），所以作者在
   Linux 上永远看不到这个问题。

**预期实际**（repro_01，Linux）：`encoder gzip header = 1f8b0800000000000003`、`OS byte = 0x03`、
`PASS`；脚本同时构造 `…0b` 的头演示 Windows 失败模式。在 Windows 上跑则 `FAIL`。

**建议修法**：不要依赖 `gzip`/`zlib` 自动写头。手写 10 字节规范头 + raw deflate：
```python
def _gzip(data: bytes) -> bytes:
    import zlib
    hdr = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03"   # SPEC §5 逐字节钉死
    co = zlib.compressobj(6, zlib.DEFLATED, -15)         # raw deflate
    body = co.compress(data) + co.flush()
    return hdr + body + struct.pack("<LL", zlib.crc32(data), len(data) & 0xFFFFFFFF)
```
这样顺带解决 L-1（不再依赖 3.11 的 `mtime=` 关键字参数）。

---

## 4. Medium

### M-1 gzip 10 字节头完全没校验（§5 的 MUST 未实现）

**位置**：`fsec.py:211-223`、`SPEC.md:85-87`　**状态**：【静态确认】

解码分支只做了：`zlib.decompressobj(31)` → `decompress` → 查 `eof` / `unused_data` /
输出上限。**一个头字节都不读**。`zlib.decompressobj` 会接受任意合法 gzip 头：
FLG 带 FNAME/FCOMMENT/FHCRC、MTIME≠0、XFL≠0、OS≠3 都照单全收。

**预期实际**（repro_02）：`canonical` 接受（OK）；`os=0x0b`、`mtime!=0`、`xfl=2`、
`flg=FNAME` 四个**全部 ACCEPTED** → 四个 FINDING；`multi-member`、`trailing-junk`
被正确拒绝（OK）。

**影响**：违反 §5「解码器 MUST 只接受规范参数产出的位流」；同一明文存在大量"合法"
文件表示，§1 的"逐字节可验证"落空；也是 H-2 至今没暴露的原因。

**建议修法**（解码入口处，先比头再解压）：
```python
GZIP_HDR = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03"
if len(data) < 10 or data[:10] != GZIP_HDR:
    raise FsecError(E_DECOMP, "gzip: non-canonical header")
```

---

### M-2 zstd 的 checksum / content-size / skippable 帧未校验

**位置**：`fsec.py:177-193`、`SPEC.md:80-82`　**状态**：【静态确认】代码；【待脚本确认】skippable 行为

§5 要求 `write_checksum=False`、`write_content_size=True`、不使用 skippable 帧、单帧。
解码器只检查了"单帧 + eof + 无尾部"，没有解析帧头（FHD / Window Descriptor）。

**预期实际**（repro_05）：
* `with-checksum`（`ZstdCompressor(write_checksum=True)`）→ **ACCEPTED**（应拒）→ FINDING
* `no-content-size` → **ACCEPTED**（应拒）→ FINDING
* `skippable-prefix`（`b"\x50\x2a\x4d\x18"` + len + payload 再跟正常帧）→ 预期
  **ACCEPTED**（libzstd 的流式解码会透明跳过 skippable 帧）→ FINDING
* `two-frames`、`trailing-junk` → 应被拒 → OK

前两条是确定的（代码里没有任何帧头解析）；skippable 一条取决于 libzstd 行为，
若脚本显示被拒，则 M-2 只保留前两条。

**影响**：非规范位流被接受；同一明文多种文件表示；与 M-1/M-3 同属"§5 只写在文档里"。

**建议修法**：解压前解析 zstd 帧头——`FHD` 字节的 bit2（Checksum_flag）必须为 0、
bit6-7（FCS_flag）必须非 0（有 content size）、bit0-1（Dict_ID）必须为 0；
首 4 字节必须是 `28 b5 2f fd`（skippable 的 magic 是 `50-5f 2a 4d 18`，首字节即不同，
可直接拒）。

---

### M-3 xz 的 check 类型未校验（NONE / CRC32 也接受）

**位置**：`fsec.py:195-209`、`SPEC.md:83-84`　**状态**：【静态确认】

`lzma.LZMADecompressor(format=FORMAT_XZ)` 只按流内声明的 check 类型做校验，
不会要求它必须是 CRC64。§5 明确要求 `check = CRC64`。

**预期实际**（repro_06）：`check=NONE`、`check=CRC32` → **ACCEPTED**（应拒）→ 两个 FINDING；
`padding-4`（4 个 0 字节的 stream padding）、`two-streams`、`truncated` → 应被拒 → OK。

**建议修法**：读 stream footer 的 check ID（倒数第 2 字节，`0x04` = CRC64）再解压；
或用 `lzma` 解码后手工核验 check 字段。

---

### M-4 zstd 单次 `decompress` 无输出上限，`E_LIMIT` 在内存膨胀之后才判

**位置**：`fsec.py:182-186`（对比 `fsec.py:200`、`fsec.py:214`）　**状态**：【静态确认】结构 /【待脚本确认】峰值数值

```python
out = bytearray()
obj = zstd.ZstdDecompressor().decompressobj()
...
    out += obj.decompress(data[start:end])   # 没有 max_length
    if len(out) > limit:                     # 内存已经物化完了才判
        raise FsecError(E_LIMIT, ...)
```

`python-zstandard` 的 `ZstdDecompressionObj.decompress(data)` **没有 `max_length`
参数**（只有一次性 `ZstdDecompressor.decompress()` 有 `max_output_size`）。gzip 用
`limit + 1`、xz 用 `max_length=limit+1`，唯独 zstd 没有 —— 这是一个明显的不对称。

zstd 的 RLE block 允许"3 字节块头 + 1 字节载荷 = 128 KiB 输出"（32768:1），
一个 64 KiB 的压缩分片单次调用最多可物化约 2 GiB。

**预期实际**（repro_07，默认 400 个 RLE block）：文件约 1.6 KiB、输出 50 MiB、
`max_output=1 MiB`，返回 `E_LIMIT`（行为正确），但 `ru_maxrss` 峰值涨约 50 MiB；
同一脚本的 gzip 对照组峰值只涨约 1 MiB（`max_length` 生效）。

**影响**：`Limits.max_output` 不再是一个可靠的内存边界。需要有效 tag（即知道密码）
才能到达这里，所以是"持有密码但不可信的输入"场景（多租户服务、用户上传容器）。

**建议修法**：改用 `ZstdDecompressor().decompress(data, max_output_size=limit + 1)`
（一次性、单帧、天然拒绝尾部），或 `stream_reader` + 有界 `read()`；若必须用
`decompressobj`，就按 `limit` 反推每次可喂的最大压缩字节数（留足压缩比余量）。

---

### M-5 zstd 窗口不受 `Limits` 约束；合法的 windowLog=31 帧被判 `E_DECOMP`

**位置**：`fsec.py:179`（`ZstdDecompressor()` 未设 `max_window_size`）、
`fsec.py:69-85`（`Limits` 只有输出/内存/ct 三项）　**状态**：【待脚本确认】具体阈值随 libzstd 版本

两个问题：
1. **策略绕过**：`Limits` 只限制"解压输出"，不限制"解码器工作内存"。zstd 帧可以声明
   一个巨大窗口却只产出 1 字节明文，于是 `max_output=1 MiB` 的调用方仍然可能分配上百 MiB。
2. **合规输入被拒**：zstd 默认窗口上限约 `windowLog=27`（128 MiB）。`windowLog` 28–31
   的帧是 RFC 8878 / SPEC §5 都允许的合法位流，却会被 libzstd 以
   "Frame requires too much memory" 拒绝，落到 `E_DECOMP`（**格式错误**）而不是 `E_LIMIT`（**策略**）。
   同一文件在不同 libzstd 版本/构建上行为不同。

**预期实际**（repro_10）：`windowLog=17` 成功；`windowLog=27` 成功但峰值明显上涨 →
FINDING；`windowLog=31` → `E_DECOMP` → FINDING（若某个构建反而接受，脚本会说明）。

**建议修法**：显式 `ZstdDecompressor(max_window_size=...)`，把这个值纳入 `Limits`
（例如 `max_window=64 MiB`），并把超窗口映射为 `E_LIMIT` 而不是 `E_DECOMP`；
SPEC §7 也应补上"解码器工作内存"这一维度。

---

### M-6 §7 默认策略内，84 字节文件仍可吃 1 GiB + 数十秒（且 `time` 无独立上限）

**位置**：`fsec.py:73-85`、`SPEC.md:110-115`　**状态**：【待脚本确认】具体秒数

> 注意：这条**不是**已知的"畸形头跑超长 KDF"（那条已被 `max_lanes` / `max_work` 挡住，
> 且能正确返回 `E_LIMIT`）。这里说的是**完全合法、完全在策略内**的头依然很贵。

```
A) mem_kib = 1 048 576, time = 16, lanes = 1   →  work = 16 777 216 = max_work，全部通过
B) mem_kib = 8,          time = 2 097 152, lanes = 1 →  work = 16 777 216 = max_work，全部通过
```

A：1 GiB 内存 + 16 遍，手机上数十秒；B：只有 8 KiB 内存却跑 200 万遍，CPU 时间全在
`time` 循环里。也就是说 **`mem_kib × time` 这个成本模型允许"极小内存换满额 CPU"**，
攻击者可以用几乎零内存预算并发很多份。

**另外**：`decode()` / `decode_file()` 的 `limits` 参数是可选的，默认就是
`Limits()`（1 GiB / 16 GiB·次）。"直接调 `fsec.decode(pw, data)`"的库使用者自动获得
这个 DoS 面。

**预期实际**（repro_08 `--heavy`）：A 数秒到数十秒、峰值约 1 GiB；B 数秒、峰值约 1 MiB。

**建议修法**：
1. `Limits` 增加 `max_time`（如 64）与 `max_mem_kib` 的移动端默认（64–256 MiB）；
2. SPEC §7 把"成本模型"改成 `time ≤ T_max` 且 `mem_kib ≤ M_max`，而不是只给乘积；
3. 若要暴露给不可信输入，需在**认证前**就对"每个来源/时间窗"做预算（限流），
   因为 Argon2 的成本天生在认证之前。

---

### M-7 两个向量被单测与 `run_checks` 双重跳过，§8 未真正执行

**位置**：`gen_vectors.py:63-64`、`test_fsec.py:97-100`、`run_checks.py:52-54`
**状态**：【静态确认】

`gen_vectors.py:63-64` 只给 `len(pt) <= 4096` 的向量写 `plaintext_hex`。于是
`heavy-256m-zstd`（`HEAVY` 参数）和 `incompressible-32k-gzip`（32 KiB 哈希拼接）没有明文。
而两处消费方都是：

```python
if "plaintext_hex" not in v:   # test_fsec.py:97
    continue                    # test_fsec.py:100
```

`run_checks.py:53-54` 同样 `continue`。结果：**这两个向量的 `header_hex`、`ct_sha256`、
`file_sha256`、`decode()` 从未被任何检查跑过**，§8 的"每个向量"只对 6/8 成立。
`heavy-256m-zstd` 还恰好是唯一覆盖 `HEAVY`（256 MiB 内存、`lanes=4`）的向量。

**预期实际**（repro_09）：列出 2 个"从未被字节校验"的向量 + 一条 `spec_sha256` 校验
（`vectors.json:3` 记录了这个哈希，但**没有任何测试校验它**；如果 SPEC 在生成向量后
被改过，向量与规范的绑定已经断了，却不会有任何告警）。

**建议修法**：要么给大向量写 `plaintext_sha256` 并在消费方按"流式生成 + 比对哈希"
处理（不落 `plaintext_hex` 也能验），要么在 `run_checks.py` 里显式标注"跳过"并计入
报告（现在是静默跳过）；`spec_sha256` 应作为一条断言。

---

### M-8 向量"自证"：没有外部参考锚点

**位置**：`gen_vectors.py:42`、`test_fsec.py:103-108`　**状态**：【静态确认】

`vectors.json` 全部由 `fsec.encode` 生成，测试又只用 `fsec.encode` 复算并与
`fsec.decode` 对拍。这条链**完全自洽**：如果 `derive_key` 有系统性错误——salt 顺序
写反（`BUILTIN_SALT + salt`）、HKDF `info` 少个字节、Argon2 `type` 写错——
向量、`file_sha256`、往返测试会**一致地错**，测试依然全绿。

唯一的外部锚点是：
* `test_fsec.py:255` 手写的 gzip 头期望值（而它恰好是跨平台会红的那条，H-2）；
* `test_fsec.py:258` 的 `28b52ffd`（zstd magic）；
* `spec_sha256`（无人校验）。

`argon2-cffi` 的 `hash_secret_raw` 参数顺序/语义如果被误解（例如把 `mem_kib` 当字节），
本项目也发现不了。

**建议修法**：加一个 `test_crypto_anchors.py`：
1. RFC 9106 §5 的 Argon2id 官方向量（`m=32, t=3, p=4`），断言 `hash_secret_raw` 输出；
2. RFC 5869 的 HKDF-SHA256 Test Case 1；
3. 一个**不 import fsec** 的 30 行独立实现，按 SPEC §1–§3 手工拼 header + 调 Argon2/HKDF/AESGCM，
   断言它产出的 `header_hex` / `tag_hex` 与 `vectors.json` 一致。

---

## 5. Low / Info

**L-1 `gzip.compress(..., mtime=0)` 需要 Python ≥ 3.11**（`fsec.py:257`）
`mtime` 关键字参数是 3.11 才加的（3.10 及更早 → `TypeError`）。`fsec.py` 的 docstring
没写最低版本，SPEC 也没有。随 H-2 的手写头修法一并解决。

**L-2 `info` 把策略超限报成格式非法**（`fsec.py:306-320`）
`info` 的定位是"只打印头部信息，不跑 KDF"，但它用默认 `Limits()`；一个 §2 完全合法、
只是 `mem_kib = 3 GiB` 的头会打印 `INVALID E_LIMIT` 并 `exit 2`。而且 `info` 不接受
`--max-mem-kib`（只有 `decode` 有，`fsec.py:301`）。建议 `info` 用"格式上限"
（`max_mem_kib=4*1024*1024, max_lanes=255, max_work=2**63, …`）只做格式校验，
或把输出改成 `FORMAT-OK / POLICY-REJECTED` 两段。

**L-3 `decode` 一次性读入整个文件**（`fsec.py:233`、`fsec.py:284-286`）
`fh.read()` 先把整个文件读进内存，`max_ct = 64 GiB` 只挡住"读完之后继续处理"。
建议先 `os.fstat(fh.fileno()).st_size` 判长度，或改用流式 GCM（`Cipher` + `update`）。

**L-4 `assertIn` 弱断言**（`test_fsec.py:116`）
`self.assertIn(ctx.exception.code, case["codes_allowed"])`。目前每个 case 的
`codes_allowed` 都只有 1 个元素，等价于 `assertEqual`；但字段名暗示"允许多个"，
将来一放宽就会静默削弱。建议在 `codes_allowed` 长度 > 1 时显式打印"宽松断言"。

**I-1 7 个向量共用同一 (key, nonce)**（`gen_vectors.py:17-18`）
`SMALL` 参数的 7 个向量共用 `SALT`/`NONCE` → 同一 Argon2 key + 同一 GCM nonce 加密
7 份不同明文（`HEAVY` 的那一个换了参数，所以 key 不同）。这是**测试数据**，但在真实系统里是灾难性的 nonce 复用（可恢复异或密钥流）。
建议给每个向量换不同 nonce，或在 `vectors.json` 里加一句警告，避免有人把固定
"salt/nonce 模板"抄进生产。

**I-2 `threads` 不参与 KDF**（`fsec.py:129-130`、`fsec.py:153-162`）
`hash_secret_raw` 只收 `parallelism=lanes`，`threads` 仅用于校验。SPEC §2 允许
`threads ∈ {0, lanes}`，两种编码产生**同一个 key**（字段本身在 AAD 里，所以篡改会被
tag 抓到）。不是 bug，但字段是冗余的；建议 SPEC 说明"threads 只是为了未来的线程数
提示，不影响派生结果"。

**I-3 不可达的 `E_COMP`**（`fsec.py:225`）：`comp` 已在 `parse_header` 校验过，这行永远到不了。

**I-4 没有 `_HDR.size` 自检**（`fsec.py:34`）：`_HDR = struct.Struct("<4sBBBBIIBBBBB3s32s12s16s")`
当前正好 84 字节（已按 `text-gzip` 的 `header_hex` 逐字段核对）。但没有 `assert _HDR.size == HEADER_LEN`，
将来改格式串只能靠向量测试发现——而向量是自证的（M-8）。建议加一行断言。

**I-5 `except Exception → E_TAG`**（`fsec.py:236-237`）：对攻击者隐藏细节是对的，
但也会把将来的编程错误（比如 nonce 长度写错）变成 `E_TAG`。建议至少
`except (InvalidTag, ValueError)` 收窄。

**I-6 孤立代理项的密码**（`fsec.py:151`）：`password.encode("utf-8")` 对
`"\ud800"` 这类孤立代理项抛 `UnicodeEncodeError`（非 `FsecError`）。这是调用方输入
而非文件输入，优先级低，但同属"非规范错误码"一类。

---

## 6. 规范本身的设计问题（不是实现 bug）

**D-1 §2 的字段范围与 Argon2 约束不相容** → 直接导致 H-1。
`mem_kib ∈ [8, 4 GiB]` 与 `lanes ∈ [1,255]` 独立取值时，大量组合（`mem < 8·lanes`）
在任何 Argon2 实现里都不可能成功。规范要么加联合约束 `mem_kib ≥ 8·lanes`，要么定义
一个"KDF 参数被底层拒绝"的专用错误码。

**D-2 §5 把 gzip 头 OS 字节钉死为 0x03，但主流库不给你这个自由** → 直接导致 H-2。
`zlib` 的 gzip 封装按编译期 `OS_CODE` 写 OS；CPython 的 `gzip` 在 `mtime != 0` 时
甚至硬编码 `0xFF`（`/usr/lib/python3.12/gzip.py:287`）。规范若坚持逐字节确定，
就必须要求实现**手写 10 字节头 + raw deflate**，并在 §5 里明说"不得依赖
gzip/zlib 的高层封装"。

**D-3 §5「解码器 MUST 只接受规范参数产出的位流」对压缩等级不可判定。**
deflate/zstd 的 level 不留下可验证标记（gzip 的 XFL 只是提示，且 SPEC 又要求 XFL=0）。
因此这条 MUST 对 `level 3` / `preset 6` 部分**无法实现**，只能对"帧数、尾部、头字节、
checksum 位、check 类型"这些可验证的部分生效。建议 §5 明确区分
「可校验的规范性参数」与「编码侧约定（不要求解码器校验）」。

**D-4 §7 用 `mem_kib × time` 当唯一成本模型，缺 `time` 的独立上限** → M-6。
"8 KiB × 200 万遍"与"1 GiB × 16 遍"在这个模型下等价，但前者几乎不占内存，
攻击者可以低成本并发。建议加 `time ≤ T_max`。

**D-5 §7 只约束"解压输出"，不约束"解码器工作内存"** → M-5。
zstd 窗口、xz 字典都是工作内存，可以远大于输出。建议增加 `max_window` / `max_dict`。

**D-6 §6 的顺序表没有 `E_LIMIT` 的位置，而 `E_LIMIT` 在流程里出现两次**
（KDF 前的策略超限、认证后的输出超限）。§6 只列了 7 个"头部"码的顺序，
§7 又说"超限一律在跑 KDF 之前报 E_LIMIT"——但"解压输出超限"必然在认证之后。
建议在 §6 里画一条完整的判定流水线，而不是只给头部 7 个码的偏序。

**D-7 §8 的"逐字节可验证"对没有明文的大向量不可执行** → M-7。
`vectors.json` 只给 `ct_sha256`，不给 `ct` 原始字节；没有 `plaintext_hex` 的向量，
独立实现既不能复算也不能对照。建议：要么给所有向量写 `plaintext_sha256` + 生成规则，
要么从 §8 里删掉"每个"并明确列出哪些向量只做"存在性"检查。

---

## 7. 测试套件质量评估

### 7.1 覆盖矩阵

| 规范要求 | 有测试 | 位置 | 缺口 |
|---|---|---|---|
| 84 字节头 / 截断 | 是 | `test_fsec.py:38-43` | 覆盖 0..83，很好 |
| magic/ver/flags/comp/kdf 顺序 | 是 | `test_fsec.py:54-68` | 只单字段，未测多错并存 |
| E_PARAMS 单字段 | 是 | `test_fsec.py:45-68` | **未测 `mem<8·lanes`（H-1）** |
| E_LIMIT 策略（mem/lanes/work） | 是 | `test_fsec.py:70-75, 217-237` | 未测 `max_ct` |
| 错误码优先级 + 不消耗 KDF | **否** | — | repro_04 |
| KDF 正确性（salt 顺序/HKDF/type） | **否（自证）** | — | M-8 |
| AAD = header[0:68] | 是 | `test_fsec.py:164-170` | 很好 |
| 追加 / 插入 / 逐字节认证 | 是 | `test_fsec.py:145-155` | 很好 |
| gzip 10 字节头（编码） | 是 | `test_fsec.py:251-259` | 只在 Unix 成立（H-2） |
| gzip 10 字节头（解码必须拒非规范） | **否** | — | M-1 |
| gzip 单成员 / 尾部 | 是 | `test_fsec.py:174-200` | 未测 FNAME/FHCRC |
| zstd 单帧 / 尾部 | 是 | 同上 | 未测多帧串联 |
| zstd checksum/content-size/skippable | **否** | — | M-2 |
| xz check 类型 / padding / 多 stream | **部分** | 只测尾部 `JUNK` 与截断 | M-3 |
| 解压输出上限 | 是 | `test_fsec.py:202-210` | 但 zstd 先膨胀后判（M-4） |
| 空 ct / 84 字节文件 | **否** | — | repro_11 |
| CLI 退出码 | 是 | `test_fsec.py:274-301` | 未测非 `FsecError` 的 traceback 路径 |
| 跨平台字节确定性 | **否** | — | H-2 |

### 7.2 断言强度

* 大部分负向测试都断言了**具体错误码**（`assertEqual(ctx.exception.code, ...)`），这点做得好。
* `test_fsec.py:116` 的 `assertIn` 是唯一弱断言（见 L-4）。
* `test_fsec.py:154` 的逐字节认证只断言 `assertRaises(FsecError)`，不断言码——这里可以接受
  （任何码都算"检出"），但它把"头部字段被改后返回 E_PARAMS/E_LIMIT"也算作检出，
  所以它证明的是"没有静默成功"，不是"都返回 E_TAG"。
* **`test_bomb_hits_output_limit` 是唯一涉及资源耗尽的测试**，用的是"8 MiB 输出 + 1 MiB 上限"，
  太小，碰不到 M-4 的放大效应（需要 64 KiB 以上的压缩分片）。

### 7.3 已知的"曾经卡死"

`test_every_byte_is_authenticated` 原先会因畸形头触发超长 KDF——这条已由
`Limits.max_lanes` / `max_work` 修好，且修复位置正确（`parse_header` 内、KDF 之前，
`fsec.py:138`）。**本次审计确认这两项上限本身没有可绕过路径**：
`decode` / `decode_file` / `_main` 三条入口都把它们传下去了，且
`limits.check_kdf` 在 `derive_key` 之前调用。剩下的问题是"合法但昂贵"的头（M-6），
不是"绕过"。

---

## 8. 已确认没有问题的部分

审计没有发现问题、且**动手核对了代码/向量**的部分：

1. **认证边界完整，没有未认证字节。** AAD = `blob[0:68]`（`fsec.py:145`），
   覆盖 magic..nonce；`tag` 在 68..84、`ct` 在 84..EOF，全部进入 GCM 认证范围。
   (a) tag 后追加 → 变成 ct 的一部分 → `E_TAG`；(b) ct 中间插入 → `E_TAG`；
   (c) 改 `comp`（降级）→ `comp` 在 AAD 里 → `E_TAG`；(d) 空 ct + `none` → 合法空明文；
   (e) 84 字节文件 → 合法空明文。见 `repro_11`。
   "攻击者已知密钥可以重算 tag" 不构成降级——那等于有权造新文件，原文件仍然改不动。
2. **§6 的头部错误顺序与实现一致**（`fsec.py:104-136`）：TRUNC→MAGIC→VERSION→FLAGS→
   COMP→KDF→PARAMS，且 `E_LIMIT` 在所有格式校验之后、KDF 之前。多错并存的优先级
   与"不消耗 KDF"由 `repro_04` 计时验证。
3. **AAD 定义与 §3 完全一致**：`salt || BUILTIN_SALT` 顺序正确（`fsec.py:155`）、
   HKDF salt = 32 个 0（`fsec.py:166`）、`info = b"FSEC1/kdf" || AAD`（`fsec.py:167`）、
   `hash_len=32`、`parallelism=lanes`、`version=0x13`、`type=ID`。
4. **`struct` 布局**：`<4sBBBBIIBBBBB3s32s12s16s` = 84 字节，`<` 前缀无对齐问题；
   已用 `vectors.json` 的 `text-gzip` `header_hex` 逐字段核对（magic/ver/flags/comp/kdf/
   mem/time/lanes/threads/tag_len/a2ver/a2type/reserved/salt/nonce/tag 全部对得上）。
5. **`E_TAG` 不区分"密码错"与"被篡改"**（`fsec.py:236-237`），符合 §4/§6。
6. **认证失败不输出任何明文片段**：`decode` 在 GCM 返回后才解压，CLI 在 `decode`
   返回后才写文件（`fsec.py:328-331`）。
7. **`none` 语义正确**：`comp=0` 时直接返回 GCM 解密结果，不做任何处理
   （合法但内容其实是 zstd 的载荷会被原样返回——这是 `none` 的正确语义，不是 bug）。
8. **xz padding / 多 stream / 尾部垃圾被拒**：`unused_data` 检查覆盖了这几种
   （`repro_06` 的 padding/two-streams 两行预期 OK），**但没有测试**。
9. **gzip 多成员 / 尾部垃圾被拒**：`zlib.decompressobj` 在第一成员结束即 `eof`，
   剩余进 `unused_data`（`fsec.py:221-222`），符合 §5。

---

## 9. 修复优先级建议

1. **立刻**：H-1（一行 `mem_kib < 8 * lanes` 检查 + `derive_key` 兜底）——
   这是唯一能让 `decode()` 抛非 `FsecError` 的路径，且零成本可达。
2. **立刻**：H-2（手写 gzip 头）——同时解决 L-1，代价 5 行。
3. **本迭代**：M-1/M-2/M-3（把 §5 的 MUST 真正实现，或在 SPEC 里降级为 SHOULD 并写清
   "解码器只做结构校验"）。三选一，但必须一致：不能文档说 MUST、代码不验。
4. **本迭代**：M-7（大向量 + `spec_sha256` 的校验）——测试套件的可信度问题。
5. **下迭代**：M-4/M-5/M-6（资源边界：zstd 分块上限、窗口预算、`max_time`）。
6. **下迭代**：M-8（外部参考锚点）——这是唯一能发现"KDF 系统性错误"的手段。

---

## 10. 运行结果回填表

父会话跑完 `sh audit/run_all.sh` 后，把每行结论填进最后一列：

| 脚本 | 预期 | 实际 |
|---|---|---|
| repro_01_gzip_os_portability.py | Linux PASS / Windows FAIL | ⬜ |
| repro_02_gzip_header_not_checked.py | FAIL（4 个非规范头被接受） | ⬜ |
| repro_03_argon2_mem_lt_8lanes.py | FAIL（`(8,2)` 起抛 HashingError） | ⬜ |
| repro_04_error_order_no_kdf.py | PASS | ⬜ |
| repro_05_zstd_noncanonical.py | FAIL（checksum/no-csize/skippable 被接受） | ⬜ |
| repro_06_xz_noncanonical.py | FAIL（check=NONE/CRC32 被接受） | ⬜ |
| repro_07_zstd_output_limit_after_alloc.py | FAIL（峰值 ≫ max_output） | ⬜ |
| repro_08_policy_cost.py（`--heavy`） | FINDING（秒级 + 1 GiB） | ⬜ |
| repro_09_vector_gaps.py | FAIL（2 个跳过 + nonce 复用 + spec_sha256） | ⬜ |
| repro_10_zstd_window_limits.py | FAIL（窗口不受限 / windowLog31 被拒） | ⬜ |
| repro_11_auth_boundary.py | PASS（无未认证字节） | ⬜ |

若某条脚本的"实际"与本报告的"预期"不符，以脚本输出为准，并按脚本里的
`FINDING`/`OK` 文案修正对应条目——脚本的判断条件已经写成"规范要求 vs 实际行为"的对照，
不依赖我的预测。
