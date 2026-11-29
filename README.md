# FSEC-1：可逐字节验收的加密容器（规范 v1.3 + 解码器 + 检验套件）

把“magic/ver/flags/comp/kdf + kdf_params + salt(32) + nonce(12) + tag(16) → 慢 KDF →
AES-256-GCM → 解压”这套草图，补成一份**第三方只读规范就能独立实现**的格式，
并给出参考解码器与可重复的验收体系。

## 结论

| 问题 | 答案 | 证据 |
|---|---|---|
| 原始那段步骤能直接实现吗 | **不能**，缺 19 处硬信息 | 见 `SPEC.md` §9–§11 的修订表 |
| 补完后能跨实现逐字节一致吗 | **解密侧能** | 子 agent 只读 SPEC 独立重写，8/8 向量 + 35/35 错误用例全过 |
| 同一明文加密两次字节相同吗 | **不能**（salt/nonce 随机） | 固定 nonce 时可复现，见 `determinism` 检查 |
| 畸形输入的错误码契约完整吗 | 现在完整了 | 35 条错误用例，含 6 条 E_DECOMP、3 条 E_LIMIT、4 条多故障优先级 |

## 目录

| 文件 | 作用 |
|---|---|
| `SPEC.md` | 规范 v1.3：字段表、KDF、压缩参数、10 个错误码与**完整优先级链**、策略上限、三份修订记录 |
| `fsec.py` | 解码器（`decode`/`decode_file`/CLI）；`encode`/`encode_raw` 仅供造向量与负向测试 |
| `gen_vectors.py` | 生成 `vectors.json`：8 正向量（各自独立 salt/nonce）+ 35 错误用例 |
| `test_fsec.py` | 33 个单元测试，含 RFC 5869 / Argon2id 外部锚点 |
| `run_checks.py` | 9 项总检 → `REPORT.md` + `report.json` |
| `fuzz.py` | 结构化模糊测试：畸形输入只能变成 `FsecError` |
| `independent/` | 子 agent 的盲测产物：只读 SPEC 写的第二实现 + 验证器 + 结果 |
| `audit/` | 子 agent 的对抗审计：`AUDIT.md` + 11 个单假设复现脚本 |

## 用法

```bash
python3 run_checks.py --quick     # ~50s
python3 run_checks.py             # ~60s，含模糊测试与全字节扫描
python3 -m unittest -v test_fsec
python3 fuzz.py 400 1

python3 fsec.py info  secret.fsec            # 只看头部，不跑 KDF
python3 fsec.py decode secret.fsec -o out    # 交互式输密码，失败退出码 3
```

## 格式

```
0     4     5      6     7     8          24      56     68    84
|magic|ver |flags |comp |kdf |kdf_params |salt  |nonce |tag |ct...
```

84 字节定长头，ct 到 EOF，小端，`AAD = header[0:68]`：

```
key = HKDF-SHA256(Argon2id(pw, salt‖BUILTIN_SALT, mem,time,lanes),
                  salt=0^32, info=b"FSEC1/kdf"‖AAD)
```

四条硬约束（都是踩过坑才写进去的）：

1. **AAD 覆盖整个头**。否则攻击者改 `comp` 为 `none`，GCM 照样通过，输出的是压缩字节。
2. **先认证后解压**，失败不吐半个字节。
3. **资源上限在 KDF 之前判**：`mem_kib`、`lanes`、`time`、`mem_kib×time` 四项策略。
4. **zstd 先读帧头**：`content_size`/`window_size` 超限直接 E_LIMIT。1.6 KB 的文件能膨胀
   到 50 MiB，先解压再判会真分配 67 MiB。

## 检验结果（`REPORT.md`）

| 检查 | 结果 |
|---|---|
| 单元测试 | 33/33 |
| 向量逐字节 | 8/8（header/ct/file/明文四种 sha256 全等） |
| 错误码 | 35/35 |
| 往返矩阵 | 28 组（4 种压缩 × 7 种载荷） |
| 确定性 | 固定 nonce 加密可复现；解密 3 次一致 |
| 新进程解码 | 通过 |
| **第三方实现** | **8/8 向量 + 35/35 错误用例**（只读 SPEC 重写） |
| 模糊测试 | 400 轮，0 非预期异常，0 认证绕过 |
| 每字节认证 | 226 次单字节翻转，0 漏检 |

## 实机性能（本机 aarch64 / proot）

| Argon2id 参数 | 耗时 |
|---|---|
| 256 MiB × 3, par 4 | 1.34 s |
| 512 MiB × 4, par 4 | 2.47 s |
| 1 GiB × 4, par 4 | **4.74 s**（建议档，不是 20 s） |

## 已知取舍

- **无密钥承诺**：错密码与篡改都报 `E_TAG`，这是 GCM 固有性质。需要区分时在明文前加
  `HMAC(key,"commit")`，SPEC 暂未纳入。
- **不支持流式**：单条 GCM 上限 `2^36-32` 字节；更大的文件需要分块模式，属于 v2 议题。
- **压缩位流不做跨库承诺**：`ct_sha256` 只在 `toolchain` 记录的库版本下成立；换 zstd/zlib
  版本只保证可解码 + 明文一致。
- **zstd checksum / xz check 类型不拒绝**：编码器侧参数，解码侧不验证（有意为之，见 SPEC §5）。
