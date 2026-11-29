# RESULT — FSEC-1 独立实现盲测（第二轮，SPEC v1.1）

**角色**：独立实现者，第二次盲测。只读 `SPEC.md`（v1.1）与 `vectors.json`；
**没有**读、grep、import 或参考 `fsec.py` / `gen_vectors.py` / `test_fsec.py` /
`run_checks.py` / `REPORT.md`。未改动根目录任何文件。

**本轮问题**：只读 v1.1 文本，能否唯一确定 35 条 error_case 的行为？

---

## 0. 执行状态

子会话的 `bash` 仍完全不可用（无沙箱后端，`danger-full-access` 被审批拒绝），
**Python 由父会话执行**。所以“实测”列一律是**预期**，不是已跑结果。

复跑：`python3 independent/verify.py`（零外部路径依赖，末尾一行 JSON）。

---

## 1. v1.1 要求的落实对照

| 要求 | 落实位置 | 说明 |
|---|---|---|
| §2 `mem_kib ≥ 8·lanes` → E_PARAMS | `parse_header()` | 范围检查之后、time 检查之前；与 §6 的 E_PARAMS 归并 |
| §6 新优先级链 | `parse_header` → `check_policy` → `derive_key` → `aes_gcm_decrypt` → `decompress` | E_PARAMS 先于 E_LIMIT；ct 上限在 KDF 前；解压阶段 E_LIMIT 先于 E_DECOMP |
| §5 gzip 逐字节比对 10 字节头 | `_decompress_gzip()` | 手工比对 `1f8b0800000000000003`，正文用 raw deflate(-15)，不符 E_DECOMP |
| §7 ct 上限 `2^36-32` | `Policy.max_ct` | 由 64 GiB 改为 `(1<<36)-32` |
| §4 密码编码失败 → E_PARAMS | `derive_key()` | `UnicodeEncodeError` → E_PARAMS，不做 replace/ignore |
| `verify.py` 读 `password`/`limits` | `check_error_case()` + `policy_from_limits()` | 每个 case 用自己的 password；limits 按键名覆盖 Policy 字段 |
| §4 `threads` 不参与计算 | `parse_header` / `derive_key` | 仅作合法性检查，KDF 只用 lanes |
| §2 ct 长度 0 合法 | `decode_detailed()` | 不额外拒绝；comp=0 得空明文，压缩流则由解压器判 E_DECOMP |

另：`zstd` 解压加了 `max_length=limit+1`，避免“解压炸弹先吃满内存再判 E_LIMIT”。

---

## 2. 预期实测结果（待父会话回填）

| 项 | 期望 |
|---|---|
| 正向量 | `vectors 8/8`（header / tag / ct / file / 解码明文） |
| error_case | `errors 35/35` |
| 末尾 JSON | `vectors_pass=8, vectors_total=8, error_pass=35, error_total=35, failures=[]` |

正向量内容与上一轮一致（`header_hex` 168 hex、`ct_len`/`tag` 未变），第一轮的静态
核对结论（头部布局 8/8、AAD 按前 68 字节分成 5 组）继续成立，不再重复。

---

## 3. 35 条 error_case 的判定路径（静态推导）

| # | name | 变异 / 条件 | 期望码 | 实现路径 |
|---|---|---|---|---|
| 1 | truncated-header | 83 字节 | E_TRUNC_HEADER | 长度 <84 |
| 2 | empty-file | 0 字节 | E_TRUNC_HEADER | 同上 |
| 3 | bad-magic | magic[0] `46→00` | E_MAGIC | 第 1 项检查 |
| 4 | bad-version | ver `01→02` | E_VERSION | 第 2 项 |
| 5 | bad-flags | flags `00→01` | E_FLAGS | 第 3 项 |
| 6 | bad-comp | comp `01→09` | E_COMP | 第 4 项 |
| 7 | bad-kdf | kdf `01→02` | E_KDF | 第 5 项 |
| 8 | bad-mem-low | mem_kib `0` | E_PARAMS | `8 ≤ mem` |
| 9 | bad-time-zero | time `0` | E_PARAMS | `time ≥ 1` |
| 10 | bad-lanes-zero | lanes `0` | E_PARAMS | `1 ≤ lanes` |
| 11 | bad-threads | threads `3`, lanes `2` | E_PARAMS | threads ∈ {0, lanes} |
| 12 | bad-tag-len | tag_len `16` | E_PARAMS | `=32` |
| 13 | bad-argon2-version | `13→10` | E_PARAMS | `=0x13` |
| 14 | bad-argon2-type | `02→00` | E_PARAMS | `=0x02` |
| 15 | bad-reserved | reserved `ff0000` | E_PARAMS | 全 0 |
| 16 | mem-lanes-inconsistent | mem `8`, lanes `200`；`limits.max_lanes=255` | E_PARAMS | 新规则 `8·200=1600 > 8`；limits 抬高避免 E_LIMIT 抢先 |
| 17 | tampered-comp-in-aad | comp `01→03`，tag/ct 不变 | E_TAG | AAD 含 comp → 认证失败 |
| 18 | tampered-salt | salt[0] `40→c0` | E_TAG | 密钥变 |
| 19 | tampered-tag | tag[0] `fa→01` | E_TAG | 认证失败 |
| 20 | tampered-ct | ct[0] `b2→b3` | E_TAG | 认证失败 |
| 21 | appended-byte | 末尾 +1 字节（属 ct） | E_TAG | 认证失败（不是 E_DECOMP） |
| 22 | wrong-password | `definitely-not-the-password` | E_TAG | 认证失败 |
| 23 | decomp-zstd-trailing | 合法帧 + 尾随 | E_DECOMP | `unused_data` 非空 |
| 24 | decomp-zstd-truncated | 帧被截断 | E_DECOMP | `eof=False` / ZstdError |
| 25 | decomp-xz-garbage | 非 xz 数据 | E_DECOMP | `LZMAError` |
| 26 | decomp-xz-trailing | 合法 stream + 尾随 | E_DECOMP | `dec.unused_data` 非空 |
| 27 | decomp-gzip-bad-header | 10 字节头不符 | E_DECOMP | 逐字节比对失败 |
| 28 | decomp-gzip-trailing | 合法成员 + 尾随 | E_DECOMP | `unused_data` 长度 > 8 |
| 29 | limit-output | `limits.max_output=1048576` | E_LIMIT | zstd `max_length=limit+1` → 越限 |
| 30 | limit-ct | `limits.max_ct=10`，ct=44 | E_LIMIT | 策略检查在 KDF 前 |
| 31 | limit-mem | mem `3145728` KiB（3 GiB，格式合法） | E_LIMIT | mem > 默认 1 GiB |
| 32 | precedence-flags-over-all | flags=1，comp=9，kdf=2，mem=0 | E_FLAGS | 顺序：flags 最先 |
| 33 | precedence-comp-over-kdf | comp=9，kdf=2，mem=0 | E_COMP | comp 先于 kdf |
| 34 | precedence-kdf-over-params | kdf=2，mem=0 | E_KDF | kdf 先于 params |
| 35 | precedence-params-over-limit | mem=0，lanes=200 | E_PARAMS | params 先于 limit |

每条只命中一个分支，且分支在 v1.1 中有明确文本依据——**没有一条需要猜测**。

---

## 4. 残留的 SPEC-GAP（v1.1 之后）

v1.0 我提的 G1–G19 已在 §9 逐条收口，我逐条核对了实现，**没有回归**。
只剩下面 3 条，均不影响 35 条用例的判定，也不影响合法文件的逐字节复现：

**G19（残留，非阻断）— §8 内部仍有一处矛盾**
§8 正文说“任何实现必须能对每个向量复算出**完全相同的**这些值”，同一节的
`toolchain` 注又说“跨库只要求可解码，不要求 ct 位流一致”，§9 的 G19 行也是后者。
同机同库两者都成立；换 zstd/zlib 版本时前者会让正确实现“失败”。
**判读建议**：若 `ct_sha256` 对不上而 header/aad/plaintext 全对，归因于库版本。

**G20（新增，属于 vectors.json 的 schema 缺口）— `limits` 的键名/单位/语义未定义**
§8 只说“可选带 `limits`（覆盖策略上限）”，没定义：键名是什么、单位是什么、
是**部分覆盖**还是**整份策略**。本实现按“部分覆盖 + 键名同 Policy 字段 + §7 单位”
处理（`max_lanes` / `max_ct` / `max_output`），未知键会打印告警而非静默吞掉。
只读 SPEC.md 无法推出这层映射，必须从 `vectors.json` 的实例反推——这是文档缺口，
不是行为歧义（实例已把键名写出来了）。

**G21（新增，轻微）— “输出超限”是否包含 zstd 帧头声明的 content size 未定义**
§6 说“解码过程中一旦越限立即 E_LIMIT”。一个 **声明** 了超大 content size、但数据
本身又损坏的帧：预检声明值 → E_LIMIT，流式解压 → 先撞 E_DECOMP。规范没说声明值
算不算“输出”。本实现按实际产出计。当前 35 条没有覆盖这种组合。

其余细则（`ct=0` + `comp≠0` 由解压器判 E_DECOMP、`lanes`/`mem×time` 超策略归 E_LIMIT
可由 §7 的“超限一律”推出）文本已足以唯一确定，只是没有向量覆盖，不列为歧义。

---

## 5. 结论

**可以从 v1.1 文本唯一确定 35 条的行为**：每条用例都落在 §2/§5/§6/§7 的显式规则上，
我按优先级链实现后预期 35/35 通过（正向量 8/8）。合法文件的逐字节复现在第一轮已实测，
v1.1 未改字节布局，本轮不改变该结论。

剩余 3 条缺口（G19 残留、G20、G21）都不阻断：G19 只在换压缩库版本时影响 `ct_sha256`，
G20 是向量文件的 schema 未写明（实例可反推），G21 是“声明长度 vs 实际输出”的边界细则
且无向量覆盖。**没有会让 35 条中任何一条结果不唯一的歧义。**
