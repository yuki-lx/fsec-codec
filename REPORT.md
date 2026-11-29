# FSEC-1 系统检验报告

- 时间：2026-11-28 12:07:04
- Python：3.12.15
- argon2-cffi / cryptography / zstandard：? / 50.0.2 / 0.25.0
- 总耗时：37.27s

| 检查项 | 结果 | 明细 | 耗时 |
|---|---|---|---|
| unit-suite | PASS | 33 tests, 0 fail, 0 err | 12.08s |
| vectors-byte-exact | PASS | 8/8 ok [] | 4.66s |
| error-codes | PASS | 35 cases [] | 2.46s |
| roundtrip-matrix | PASS | 28 组 (4 comp × 7 载荷) | 1.44s |
| determinism | PASS | 固定 nonce 下加密可复现 + 解密 3 次一致 | 0.15s |
| fresh-process-decode | PASS | exit=0 | 0.45s |
| independent-impl | PASS | vectors 8/8, errors 35/35 | 7.10s |
| fuzz | PASS | RESULT: PASS | 7.15s |
| every-byte-authenticated | PASS | 226 mutations, 0 未检出 | 1.78s |

**结论：全部通过**
