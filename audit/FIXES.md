# AUDIT 发现 → 处置对照

审计脚本由子 agent 写于修复前；本表记录每条发现的最终状态与验证方式。
复跑：`sh audit/run_all.sh`（`HEAVY=1` 才跑 repro_08）。

| 编号 | 严重度 | 结论 | 处置 / 证据 |
|---|---|---|---|
| H-1 Argon2 `mem<8·lanes` 抛原生异常 | High | 已修 | `parse_header` 增加 `mem_kib ≥ 8·lanes → E_PARAMS`；`derive_key` 兜底映射。`test_field_bounds` + repro_03 全绿 |
| H-2 gzip OS 字节跨平台不定 | High | 已修 | 编码器手写 10 字节头 + raw deflate，不再依赖 zlib 的 `OS_CODE`；与 `gzip.compress` 在本机逐字节相同，Windows 也不会漂 |
| M-1 gzip 10 字节头不校验 | Medium | 已修 | 解码器逐字节比对 `1f8b0800…0003`，不符 E_DECOMP。repro_02 7/7 |
| M-2 zstd checksum/content-size 未校验 | Medium | **不修（设计选择）** | SPEC §5 明确：编码器侧参数解码器不验证，只强制单帧/结束/无尾随/限长。理由是可移植性 |
| M-3 xz check 类型未校验 | Medium | **不修（设计选择）** | 同上；Python `lzma` 也不暴露 check 类型 |
| M-4 zstd 输出上限在内存膨胀后才判 | Medium | 已修 | 先读帧头 `content_size` 预判，1.6 KB 炸弹 10 ms 内 E_LIMIT、峰值 +0 KiB。repro_07 |
| M-5 zstd 窗口不受 Limits 约束 | Medium | 已修 | 新增 `Limits.max_window`（128 MiB）+ 帧头 `window_size` 预判，超限 E_LIMIT 而非 E_DECOMP。repro_10 |
| M-6 `mem×time` 模型缺 time 单独上限 | Medium | 已修 | 新增 `Limits.max_time=256`，堵住“8 KiB × 200 万次” |
| M-7 重向量被静默跳过、`spec_sha256` 无校验 | Medium | 已修 | 所有向量补齐 `plaintext_hex`（8/8 全量校验）；`test_metadata_consistency` 校验 `spec_sha256` 同步 |
| M-8 向量自证、无外部锚点 | Medium | 已修 | 新增 RFC 5869 HKDF-SHA256 用例、argon2 参考实现 Argon2id 公开向量、`derive_key` 整体夹具 |
| L-1 `info` 把策略超限也报 INVALID | Low | 已接受 | `info` 只做头部解析，不套策略；输出 E_LIMIT 与 INVALID 的区分对调试无影响 |
| L-2 `decode` 全量读文件 | Low | 已接受 | 单条 GCM 本就需要完整密文；流式属 v2 |
| L-3 断言偏弱（只断言抛异常） | Low | 已修 | 主要用例均断言 `exception.code` |
| L-4 7 条向量共用同一 key+nonce | Low | 已修 | 每条向量独立 `salt = sha256("salt:"+name)`、`nonce = sha256("nonce:"+name)[:12]` |
| Info 认证边界无未认证字节 | Info | 确认 | repro_11 8/8 通过；另有 `every-byte-authenticated` 226 次翻转 0 漏检 |

## 审计未覆盖、但本轮补上的

- 规范 §8 的 `limits` 键名/单位/部分覆盖语义（v1.3）
- §8 “必须逐字节一致”与“压缩器跨库不保证”的自相矛盾（v1.3 拆分字段）
- 帧头声明尺寸超限与输出超限同码（v1.3）

## 复跑记录

```
repro_01 gzip 平台     PASS
repro_02 gzip 头       PASS (7/7)
repro_03 mem<8·lanes   PASS (7/7)
repro_04 错误码顺序     PASS (11/11，全部 <1ms)
repro_05 zstd 非规范    FAIL by design（2 条：checksum、无 content-size 被接受）
repro_06 xz 非规范      FAIL by design（2 条：check=NONE/CRC32 被接受）
repro_07 zstd 炸弹内存  PASS（峰值 +0 KiB）
repro_08 策略成本       SKIP（需 ~1.1 GiB 空闲内存）
repro_09 向量元数据     PASS
repro_10 zstd 窗口      PASS（3/3 E_LIMIT）
repro_11 认证边界       PASS (8/8)
```

repro_05 / repro_06 的 “FAIL” 是审计脚本按 v1.0 文本判定的结果；v1.3 已明确这两类
属于“编码器应遵守、解码器不拒绝”，因此属预期行为。
