# FSEC-1 容器格式规范（v1.3，2026-11-28）

> v1.1 只澄清歧义、收紧校验，**字节布局未变**，v1 的文件照旧可解。
> 修订逐条见 §9。

目标：一个**可被独立实现、逐字节可验证**的“密码 → 明文”单向解码格式。
本规范只保证 **解密侧字节确定**：同一个文件 + 同一个密码，任何合格实现必须
输出**逐字节相同**的明文，或抛出同一个错误码。加密侧不保证字节稳定（随机 salt/nonce）。

关键词：MUST / MUST NOT / SHOULD 按 RFC 2119 解释。

## 1. 总览

```
+--------+-----+-------+------+-----+------------+--------+-------+-------+---------+
| magic  | ver | flags | comp | kdf | kdf_params | salt   | nonce | tag   | ct...   |
| 4      | 1   | 1     | 1    | 1   | 16         | 32     | 12    | 16    | 变长    |
+--------+-----+-------+------+-----+------------+--------+-------+-------+---------+
 0        4     5       6      7     8            24       56      68      84
```

- 定长头 = 84 字节，`ct` 从偏移 84 开始，直到文件结束（EOF），**没有长度字段**。
- 所有多字节整数为**小端**（LE）。
- 所有保留位/保留字节 MUST 为 0，解码器 MUST 校验并拒绝非 0。

## 2. 字段定义

| 偏移 | 长度 | 名称 | 取值 |
|---|---|---|---|
| 0 | 4 | magic | 必须是 ASCII `FSEC`（46 53 45 43） |
| 4 | 1 | ver | 必须 = 0x01 |
| 5 | 1 | flags | 必须 = 0x00（8 位全部保留，任何非 0 拒绝） |
| 6 | 1 | comp | 0=none, 1=zstd, 2=xz, 3=gzip，其余拒绝 |
| 7 | 1 | kdf | 1=argon2id，其余拒绝 |
| 8 | 4 | mem_kib | u32 LE，KiB。必须满足 `8·lanes ≤ mem_kib ≤ 4 194 304`（4 GiB） |
| 12 | 4 | time | u32 LE，迭代次数，必须 ≥ 1 |
| 16 | 1 | lanes | u8，并行度，必须 1..255 |
| 17 | 1 | threads | u8，必须 0 或等于 lanes（0 表示“同 lanes”） |
| 18 | 1 | tag_len | u8，**KDF 输出长度**（不是 GCM tag 长度，后者恒为 16），必须 = 32。名字是历史遗留 |
| 19 | 1 | argon2_ver | u8，必须 = 0x13 |
| 20 | 1 | argon2_type | u8，必须 = 0x02（Argon2id） |
| 21 | 3 | reserved | 必须全 0 |
| 24 | 32 | salt | 随机，加密方提供 |
| 56 | 12 | nonce | 随机，加密方提供 |
| 68 | 16 | tag | AES-GCM 认证标签 |
| 84 | .. | ct | 密文 = AES-256-GCM(压缩后的明文)。允许长度为 **0**（此时 comp 必须为 0 或压缩器能解出空串） |

## 3. 密钥派生

固定常量（**规范性**，实现必须内置）：

```
BUILTIN_SALT = hex 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
               (32 字节，即 bytes(range(32))，本项目演示用 pepper)
AAD          = header[0:68]        # magic..nonce，共 68 字节，不含 tag
```

步骤：

1. `kdf_out = Argon2id(password = UTF-8(password).encode(),
                       salt     = salt(32) || BUILTIN_SALT(32),   # 共 64 字节，顺序固定
                       memory   = mem_kib, time = time, parallelism = lanes,
                       hash_len = 32, version = 0x13, type = Argon2id)`
2. `key = HKDF-SHA256(ikm = kdf_out, salt = 32 个 0x00, info = b"FSEC1/kdf" || AAD, L = 32)`

密码处理：调用方给出的字符串按**原样** UTF-8 编码，不做 NFC 归一化、不裁剪空白、
不去尾部换行。空字符串是合法密码。

## 4. 加密 / 解密

- 加密：`pt → compress(comp) → ct`，`(ct, tag) = AES-256-GCM(key, nonce, aad=AAD)`。
- 解密：`AES-256-GCM(key, nonce, aad=AAD).decrypt(ct, tag)` → `decompress(comp)` → 明文。
- GCM：96 位 nonce，128 位 tag，明文上限 2^39-256 位。单条消息不超过 64 GiB。
- **必须先完成认证再解压**，绝不允许把未认证数据交给解压器。
- 密码是调用方给出的字符串，实现 MUST 按原样 UTF-8 编码；编码失败（如孤立代理项）
  属于调用方错误，实现 MUST 立即报 E_PARAMS，**不得**用 replace/ignore 静默改写。
- `threads` 是纯头部标志，**不参与**任何计算；实现 MUST NOT 用它替代 `lanes`。
- 认证失败时 MUST NOT 输出任何明文片段。

## 5. 压缩的规范性参数

同一 comp 值在解码侧只有一种正确语义；解码器 MUST 只接受规范参数产出的位流，
但对 zstd/xz 的**编码器侧**参数（level、preset、check 类型、content-size 等），
解码器不要求也无法验证——这些属于“产出侧必须遵守”，不属于“解码侧必须拒绝”。
解码侧真正可执行的硬约束只有：单一 stream、正常结束、无尾随字节、输出不超限。

**zstd 的内存安全要求**：解码器 MUST 先从帧头读出 `content_size` 与 `window_size`，
超限直接报 E_LIMIT（**帧头声明的尺寸超限与解压后输出超限是同一个码**），**不得先解压再判**（压缩比可达数万比一，一个 1.6 KB 的文件能膨胀到 50 MiB）。
帧头未声明 `content_size` 时，退化为分块解压并在每块后检查上限。
并对“尾部多余数据”“未结束的流”“解压后超出上限”报错。

- **comp=0 none**：明文即 ct 解密结果，不做任何处理。
- **comp=1 zstd**：zstd 帧，level 3；`write_checksum=False`、`write_content_size=True`、
  `write_dict_id=False`、单线程；不使用字典；不使用 skippable 帧；只允许一个帧，
  帧结束后不得有剩余字节。
- **comp=2 xz**：xz 容器（`FORMAT_XZ`），LZMA2，preset 6，check = CRC64，无 stream padding，
  只允许一个 stream。
- **comp=3 gzip**：deflate level 6。10 字节头 MUST 恰为
  `1f 8b 08 00 00 00 00 00 00 03`（mtime=0，XFL=0，OS=3），不带 FNAME/FCOMMENT/FHCRC，
  只允许一个成员，成员后不得有剩余字节。
  **解码器 MUST 逐字节比对这个头**（不能用会宽容解析的 `wbits=31` 直接吞），不符报 E_DECOMP。
  **编码器 MUST 显式写出这 10 字节**，不得依赖 zlib 编译期的 `OS_CODE`——否则 Windows 上
  会产出 OS=0x0b 的头，同一明文在不同平台得到不同文件字节。

## 6. 错误码（规范性）

解码器 MUST 在下列情形返回对应错误码；错误码本身是接口契约的一部分。

| 码 | 条件 |
|---|---|
| E_TRUNC_HEADER | 文件长度 < 84 |
| E_MAGIC | magic 不匹配 |
| E_VERSION | ver ≠ 1 |
| E_FLAGS | flags ≠ 0 |
| E_COMP | comp 不在 {0,1,2,3} |
| E_KDF | kdf ≠ 1 |
| E_PARAMS | 任一 kdf 参数越界（见第 2 节）或 reserved 非 0 |
| E_LIMIT | mem_kib 超过调用方策略上限；或解压输出超过上限；或 ct 长度超限 |
| E_TAG | GCM 认证失败（密码错或文件被改） |
| E_DECOMP | 压缩流非法 / 未结束 / 尾部有多余字节 |

**顺序要求（规范性，按此优先级返回第一个命中的码）**：

```
E_TRUNC_HEADER → E_MAGIC → E_VERSION → E_FLAGS → E_COMP → E_KDF
  → E_PARAMS（格式范围，含 mem_kib < 8·lanes）
  → E_LIMIT（策略上限，必须在跑 KDF 之前判完）
  → [KDF] → E_TAG（认证失败）
  → [解压] → E_DECOMP（流非法） | E_LIMIT（输出超限）
```

- **E_LIMIT 排在 E_PARAMS 之后**：`mem_kib=5_000_000` 先按 §2 判 E_PARAMS，不会被策略截胡。
- **ct 长度上限在 GCM 之前判**：超限文件一律 E_LIMIT，即使它同时会被认证拒绝。
- **解压阶段 E_LIMIT 优先于 E_DECOMP**：解码过程中一旦越限立即 E_LIMIT。
- GCM 失败一律 E_TAG，不区分“密码错”和“被篡改”。
- Argon2 库拒绝一组在 §2 范围内但物理上不可行的参数时，MUST 报 E_PARAMS 而不是抛原生异常。

## 7. 策略上限（非格式，但 MUST 可配置）

实现 SHOULD 提供默认上限：`mem_kib ≤ 1 048 576`（1 GiB）、`lanes ≤ 64`、
`time ≤ 256`、`mem_kib × time ≤ 16 GiB·次`、`ct ≤ 2^36-32` 字节（GCM 单条消息上限）、
解压输出 ≤ 1 GiB、zstd 窗口 ≤ 128 MiB。

**默认策略 MUST 至少容纳 `vectors.json` 中出现的最大参数**（当前为 256 MiB × 3、lanes 4），
否则 §8 的“全部向量通过”不可能成立。
超限一律在**跑 KDF 之前**报 E_LIMIT，防止用畸形头把解码器拖死。
（这三项是策略而非格式：字段本身在 §2 仍按格式规则校验。）

## 8. 测试向量

`vectors.json` 给出固定 password / salt / nonce / kdf_params 下的
header hex（**84 字节，含 16 字节 tag**）、ct 的 sha256、tag hex、明文的 sha256 与长度。
每个 vector MUST 带 `plaintext_hex`（否则无法从向量自身复算 ct）。
每个 error_case MUST 带 `password`，可选带 `limits` 与 `codes_allowed`（错误码集合）。
`limits` 是**部分覆盖**：键名与 §7 的策略字段同名（`max_mem_kib` / `max_lanes` / `max_work` /
`max_time` / `max_ct` / `max_output` / `max_window`），值为整数；未出现的键沿用实现默认值，
未知键 MUST 报错而不是静默忽略。
文件级的 `toolchain` 记录生成向量时的库版本——它只影响 `ct_sha256` 的可复现性，不影响解码。
任何实现必须能对每个向量复算出**完全相同的**这些值，并对 `tamper` 组返回指定错误码。

判定“可复现”的标准不是文档，而是本节向量全部通过。具体到字段：

- `header_hex`、`aad_sha256`、`tag_hex`、`plaintext_sha256`：**任何实现 MUST 一致**（纯确定性计算）。
- `ct_sha256` / `file_sha256`：在 `toolchain` 所列压缩库版本下 MUST 一致；换 zstd/zlib/liblzma
  实现时只要求**可解码**且明文一致，不要求密文位流一致（压缩器不是密码学原语，不承诺跨实现字节稳定）。

## 9. v1.1 修订记录（对应独立实现盲测发现的 G1–G19）

| 条目 | 修订 |
|---|---|
| G1 | §6 明确 E_LIMIT 位于 E_PARAMS 之后、KDF 之前；给出完整优先级链 |
| G2 | §5 gzip 改为“解码器 MUST 逐字节比对 10 字节头”，与 `wbits=31` 的宽容解析解耦 |
| G3/G4 | §5 区分“编码器侧必须遵守”与“解码侧必须拒绝”，解码侧只强制单流/结束/无尾随/限长 |
| G5 | §2 增加 `mem_kib ≥ 8·lanes`；§6 增加“Argon2 拒绝参数 → E_PARAMS” |
| G6 | §4 明确 `threads` 不参与计算 |
| G7 | §2 注明 `tag_len` 是 KDF 输出长度，非 GCM tag 长度 |
| G8 | §6 明确 ct 长度上限先于 GCM 判定 |
| G9 | §2 明确 ct 长度为 0 合法 |
| G10 | §7 的 ct 上限改为 `2^36-32`，与 §4 的 GCM 上限一致 |
| G11 | §4 明确密码编码失败 → E_PARAMS，禁止静默改写 |
| G12 | §8 要求 error_case 自带 `password` / `limits` |
| G13 | `vectors.json` 新增 E_DECOMP、E_LIMIT、错误密码、多故障优先级用例 |
| G14 | 所有 vector 必须带 `plaintext_hex`（已全量补齐） |
| G15 | §8 明确 `header_hex` 为 84 字节含 tag |
| G16 | §5 comp=0 同样受输出上限约束（§6 已覆盖） |
| G17 | §6 明确解压阶段 E_LIMIT 优先 |
| G18 | §7 要求默认策略至少容纳向量参数 |
| G19 | §8 增加 `toolchain` 元数据；跨库只要求可解码，不要求 ct 位流一致 |

## 10. v1.2 修订（对抗审计发现）

| 条目 | 修订 |
|---|---|
| H-1 | §2 已含 `mem_kib ≥ 8·lanes`（v1.1 补），审计复验通过 |
| H-2 | §5 gzip 增加“编码器必须显式写 10 字节头”，消除跨平台 OS 字节差异 |
| M-4/M-5 | §5 增加 zstd 帧头预检（content_size / window_size）要求；窗口超限属 E_LIMIT 而非 E_DECOMP |
| M-6 | §7 增加独立 `time ≤ 256` 上限，堵住“mem 很小 × time 极大” |
| M-7 | §8 的向量由 `run_checks.py` 强制全量校验（含 `spec_sha256` 同步、salt/nonce 唯一性） |
| M-8 | 测试套件增加外部锚点：RFC 5869 HKDF-SHA256 用例、argon2 参考实现 Argon2id 公开向量 |
| 向量 | 每条向量使用独立 salt/nonce（此前 7 条复用同一组，属反面示范） |

## 11. v1.3 修订（第二轮盲测的残留项）

| 条目 | 修订 |
|---|---|
| G19 | §8 拆开“必须一致”的字段（header/aad/tag/明文）与“同库版本才一致”的字段（ct/file），消除自相矛盾 |
| G20 | §8 定义 `limits` 的键名、单位、部分覆盖语义与“未知键必须报错” |
| G21 | §5 明确“帧头声明尺寸超限”与“输出超限”同为 E_LIMIT |
| M-2/M-3 | **不修，属设计选择**：zstd 的 checksum/content-size、xz 的 check 类型都是编码器侧参数，解码器不做拒绝（见 §5 第二段）。理由是跨实现可移植性优先于“规范化位流” |
