#!/usr/bin/env python3
"""验证假设：vectors.json 里的"每个向量都被逐字节校验"是否成立（SPEC §8）。

检查两件事：
 1) 哪些向量没有 plaintext_hex —— 它们在 test_fsec.py:97-100 和
    run_checks.py:52-54 都直接 `continue`，header/ct/file sha256 从未被校验；
 2) 向量之间的 (salt, nonce, params) 是否复用 —— 复用即同一个 AES-GCM key + nonce
    加密了多份不同明文（测试数据如此，但这是 GCM 的致命误用示范）。

期望：0 个被跳过的向量、0 组 nonce 复用。实际预期各有问题 → FINDING。
"""
import collections
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VEC = os.path.join(ROOT, "vectors.json")

with open(VEC, encoding="utf-8") as fh:
    data = json.load(fh)

bad = 0

# 元数据：vectors.json 记了 spec_sha256，但没有任何测试校验它
recorded = data.get("spec_sha256", "")
actual = hashlib.sha256(open(os.path.join(ROOT, "SPEC.md"), "rb").read()).hexdigest()
if recorded == actual:
    print(f"OK: spec_sha256 与当前 SPEC.md 一致（{actual[:16]}...）")
else:
    bad += 1
    print(f"FINDING: spec_sha256 与当前 SPEC.md 不一致 —— 向量是在旧版规范上生成的")
    print(f"         记录={recorded[:32]}...")
    print(f"         当前={actual[:32]}...")
    print("         （没有任何测试校验这个字段，所以规范改动不会被发现）")
skipped = [v for v in data["vectors"] if "plaintext_hex" not in v]
print(f"向量总数 = {len(data['vectors'])}, 无 plaintext_hex = {len(skipped)}")
for v in skipped:
    bad += 1
    print(f"FINDING 从未被字节校验: {v['name']:<24} comp={v['comp']} "
          f"plaintext_len={v['plaintext_len']} ct_len={v['ct_len']}")
if skipped:
    print("  原因：gen_vectors.py:63-64 只给 <=4096 字节的向量写 plaintext_hex；"
          "test_fsec.py:98-100 与 run_checks.py:53-54 遇到缺失就 continue。")

groups = collections.Counter()
detail = collections.defaultdict(list)
for v in data["vectors"]:
    p = v["params"]
    key = (v["salt_hex"], v["nonce_hex"], p["mem_kib"], p["time"], p["lanes"])
    groups[key] += 1
    detail[key].append(f"{v['name']}(comp={v['comp']})")

print()
for key, n in groups.items():
    if n > 1:
        bad += 1
        print(f"FINDING 同一 (salt, nonce, kdf_params) 复用 {n} 次 -> 同一 key + 同一 nonce：")
        print(f"        salt={key[0][:16]}... nonce={key[1]} mem={key[2]} time={key[3]} lanes={key[4]}")
        print(f"        明文：{', '.join(detail[key])}")

print()
print("附：这些向量全部由 fsec.encode 生成（gen_vectors.py:42），测试只用 fsec.encode 复算")
print("    （test_fsec.py:103-108），没有 RFC 9106 / RFC 5869 之类的外部锚点 ——")
print("    derive_key 若有系统性错误，向量与测试会一致地错，全绿。")
print(f"==> {'FAIL' if bad else 'PASS'} (issues={bad})")
sys.exit(1 if bad else 0)
