"""FSEC-1 系统检验：规范一致性 + 负向安全性质 + 确定性。

运行：python3 -m unittest -v test_fsec   或   python3 run_checks.py
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest

import fsec

HERE = os.path.dirname(os.path.abspath(__file__))
TINY = fsec.KdfParams(mem_kib=8192, time=1, lanes=1)
SALT = bytes(range(32))
NONCE = bytes(range(12))


def vec() -> dict:
    with open(os.path.join(HERE, "vectors.json"), encoding="utf-8") as fh:
        return json.load(fh)


class TestHeader(unittest.TestCase):
    def test_parse_ok(self):
        blob = fsec.encode("pw", b"data", fsec.COMP_ZSTD, TINY, SALT, NONCE)
        h = fsec.parse_header(blob)
        self.assertEqual((h.ver, h.flags, h.comp, h.kdf), (1, 0, 1, 1))
        self.assertEqual(h.params.mem_kib, TINY.mem_kib)
        self.assertEqual(len(h.raw_aad), 68)
        self.assertEqual(h.salt, SALT)
        self.assertEqual(h.nonce, NONCE)

    def test_every_truncation_rejected(self):
        blob = fsec.encode("pw", b"data", fsec.COMP_NONE, TINY, SALT, NONCE)
        for n in range(fsec.HEADER_LEN):
            with self.assertRaises(fsec.FsecError) as ctx:
                fsec.decode("pw", blob[:n])
            self.assertEqual(ctx.exception.code, fsec.E_TRUNC_HEADER, n)

    def test_field_bounds(self):
        """只改头字节；绝不拿非法参数真去跑一次巨型 KDF。"""
        base = bytearray(fsec.encode("pw", b"x", fsec.COMP_NONE, TINY, SALT, NONCE))

        def patched(off: int, size: int, value: int) -> bytes:
            b = bytearray(base)
            b[off:off + size] = value.to_bytes(size, "little")
            return bytes(b)

        cases = {
            (8, 4): [0, 7, 4 * 1024 * 1024 + 1],
            (12, 4): [0],
            (16, 1): [0],
            (17, 1): [3],
            (18, 1): [0, 16, 64],
            (19, 1): [0x10, 0x00, 0xFF],
            (20, 1): [0, 1, 3],
        }
        for (off, size), bad_values in cases.items():
            for bad in bad_values:
                with self.subTest(off=off, bad=bad):
                    with self.assertRaises(fsec.FsecError) as ctx:
                        fsec.decode("pw", patched(off, size, bad))
                    self.assertEqual(ctx.exception.code, fsec.E_PARAMS)

    def test_4gib_mem_hits_policy_not_oom(self):
        base = bytearray(fsec.encode("pw", b"x", fsec.COMP_NONE, TINY, SALT, NONCE))
        base[8:12] = (3 * 1024 * 1024).to_bytes(4, "little")  # 3 GiB：格式合法，超策略
        with self.assertRaises(fsec.FsecError) as ctx:
            fsec.decode("pw", bytes(base))
        self.assertEqual(ctx.exception.code, fsec.E_LIMIT)

    def test_threads_must_match_lanes(self):
        p = fsec.KdfParams(mem_kib=8192, time=1, lanes=4, threads=3)
        blob = fsec.encode("pw", b"x", fsec.COMP_NONE, p, SALT, NONCE)
        with self.assertRaises(fsec.FsecError) as ctx:
            fsec.decode("pw", blob)
        self.assertEqual(ctx.exception.code, fsec.E_PARAMS)


class TestErrorPrecedence(unittest.TestCase):
    """SPEC §6 的顺序是接口契约：头校验先于策略/KDF，且按固定优先级报码。"""

    def setUp(self):
        self.base = bytearray(fsec.encode("pw", b"x", fsec.COMP_NONE, TINY, SALT, NONCE))

    def _blob(self, patch: dict) -> bytes:
        b = bytearray(self.base)
        for (off, size), val in patch.items():
            b[off:off + size] = val.to_bytes(size, "little")
        return bytes(b)

    def test_header_errors_win_over_policy(self):
        huge_mem = {(8, 4): 3 * 1024 * 1024}  # 3 GiB，单独出现会 E_LIMIT
        cases = [
            ({(5, 1): 1, **huge_mem}, fsec.E_FLAGS),
            ({(6, 1): 9, **huge_mem}, fsec.E_COMP),
            ({(7, 1): 2, **huge_mem}, fsec.E_KDF),
            ({(21, 3): 0xFFFFFF, **huge_mem}, fsec.E_PARAMS),
            (huge_mem, fsec.E_LIMIT),
        ]
        for patch, code in cases:
            with self.subTest(code=code):
                with self.assertRaises(fsec.FsecError) as ctx:
                    fsec.decode("pw", self._blob(patch))
                self.assertEqual(ctx.exception.code, code)

    def test_magic_and_version_first(self):
        for patch, code in [({(0, 4): 0}, fsec.E_MAGIC), ({(4, 1): 9}, fsec.E_VERSION)]:
            with self.subTest(code=code):
                with self.assertRaises(fsec.FsecError) as ctx:
                    fsec.decode("pw", self._blob(patch))
                self.assertEqual(ctx.exception.code, code)


class TestVectors(unittest.TestCase):
    def test_recompute_and_decode(self):
        data = vec()
        self.assertEqual(data["builtin_salt_hex"], fsec.BUILTIN_SALT.hex())
        self.assertEqual(data["header_len"], fsec.HEADER_LEN)
        self.assertEqual(data["aad_len"], fsec.AAD_LEN)
        self.assertTrue(data["vectors"])
        for v in data["vectors"]:
            with self.subTest(vector=v["name"]):
                p = fsec.KdfParams(
                    mem_kib=v["params"]["mem_kib"], time=v["params"]["time"],
                    lanes=v["params"]["lanes"], threads=v["params"]["threads"])
                pt = bytes.fromhex(v.get("plaintext_hex", "")) if "plaintext_hex" in v else None
                if pt is None:
                    # 大向量只校验可解码与哈希：用固定构造重建明文
                    continue
                salt = bytes.fromhex(v["salt_hex"])
                nonce = bytes.fromhex(v["nonce_hex"])
                blob = fsec.encode(v["password"], pt, v["comp"], p, salt, nonce)
                self.assertEqual(blob[: fsec.HEADER_LEN].hex(), v["header_hex"])
                self.assertEqual(hashlib.sha256(blob[fsec.HEADER_LEN:]).hexdigest(),
                                 v["ct_sha256"])
                self.assertEqual(hashlib.sha256(blob).hexdigest(), v["file_sha256"])
                self.assertEqual(fsec.decode(v["password"], blob), pt)

    def test_metadata_consistency(self):
        data = vec()
        with open(os.path.join(HERE, "SPEC.md"), "rb") as fh:
            self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), data["spec_sha256"],
                             "vectors.json 与 SPEC.md 不同步，请重跑 gen_vectors.py")
        self.assertEqual(len({v["salt_hex"] for v in data["vectors"]}), len(data["vectors"]),
                         "salt 必须每条向量各不相同（禁止同 key 同 nonce）")
        self.assertEqual(len({v["nonce_hex"] for v in data["vectors"]}), len(data["vectors"]),
                         "nonce 必须每条向量各不相同")
        for v in data["vectors"]:
            self.assertIn("plaintext_hex", v)
        for c in data["error_cases"]:
            self.assertIn("password", c)

    def test_error_cases(self):
        for case in vec()["error_cases"]:
            with self.subTest(case=case["name"]):
                blob = bytes.fromhex(case["blob_hex"])
                limits = fsec.Limits(**case["limits"]) if case.get("limits") else None
                with self.assertRaises(fsec.FsecError) as ctx:
                    fsec.decode(case["password"], blob, limits)
                self.assertIn(ctx.exception.code, case["codes_allowed"],
                              f"{case['name']}: got {ctx.exception.code}")

class TestKAT(unittest.TestCase):
    """外部锚点：防止“实现和向量一起错，测试仍然全绿”（审计 M-8）。"""

    def test_hkdf_rfc5869_case1(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        okm = HKDF(algorithm=hashes.SHA256(), length=42,
                   salt=bytes(range(0x00, 0x0D)),
                   info=bytes(range(0xF0, 0xFA))).derive(b"\x0b" * 22)
        self.assertEqual(
            okm.hex(),
            "3cb25f25faacd57a90434f64d0362f2a"
            "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865")

    def test_argon2id_known_answer(self):
        """argon2 参考实现的公开向量（password/somesalt, m=64MiB, t=2, p=1, v=19）。"""
        from argon2.low_level import Type, hash_secret_raw

        tag = hash_secret_raw(b"password", b"somesalt", time_cost=2,
                              memory_cost=65536, parallelism=1, hash_len=32,
                              type=Type.ID, version=19)
        self.assertEqual(
            tag.hex(),
            "09316115d5cf24ed5a15a31a3ba326e5"
            "cf32edc24702987c02b6566f61913cf7")

    def test_derive_key_fixture(self):
        """把 SPEC §3 的两步派生整体钉死：换实现时这一条最容易暴露分歧。"""
        blob = fsec.encode("anchor-pw", b"", fsec.COMP_ZSTD,
                           fsec.KdfParams(mem_kib=8192, time=1, lanes=1),
                           bytes(range(32)), bytes(range(12)))
        hdr = fsec.parse_header(blob)
        self.assertEqual(hdr.raw_aad.hex(),
                         "465345430100010100200000010000000100201302000000"
                         "000102030405060708090a0b0c0d0e0f1011121314151617"
                         "18191a1b1c1d1e1f000102030405060708090a0b")
        self.assertEqual(fsec.derive_key("anchor-pw", hdr).hex(),
                         "ba605f959d15a123f251c60f7bb3564cfcc8692703493ee4b1672e9d0abe5ca3")


class TestRoundtrip(unittest.TestCase):
    def test_matrix(self):
        payloads = [b"", b"\x00", b"\xff" * 1, os.urandom(1000), bytes(range(256)) * 4,
                    b"A" * 300_000]
        for comp in (0, 1, 2, 3):
            for pt in payloads:
                with self.subTest(comp=comp, n=len(pt)):
                    blob = fsec.encode("pässwörd\u00e9", pt, comp, TINY, SALT, NONCE)
                    self.assertEqual(fsec.decode("pässwörd\u00e9", blob), pt)

    def test_empty_password_and_unicode_nfc(self):
        for pw in ("", "密码", "p\u00e4ss", "e\u0301"):
            blob = fsec.encode(pw, b"x", fsec.COMP_NONE, TINY, SALT, NONCE)
            self.assertEqual(fsec.decode(pw, blob), b"x")
            if pw:
                with self.assertRaises(fsec.FsecError):
                    fsec.decode(pw + " ", blob)

    def test_salt_and_nonce_change_ciphertext(self):
        a = fsec.encode("pw", b"same", fsec.COMP_NONE, TINY, SALT, NONCE)
        b = fsec.encode("pw", b"same", fsec.COMP_NONE, TINY, SALT, bytes(12))
        self.assertNotEqual(a, b)
        self.assertEqual(fsec.decode("pw", a), fsec.decode("pw", b))


class TestAuthentication(unittest.TestCase):
    def test_every_byte_is_authenticated(self):
        """整份文件没有一个字节是“未认证”的：任意单字节改动都必须失败。"""
        blob = fsec.encode("pw", b"payload-" * 20, fsec.COMP_ZSTD, TINY, SALT, NONCE)
        limits = fsec.Limits(max_mem_kib=65536)
        for i in range(len(blob)):
            for mask in (0x01, 0x80):
                b = bytearray(blob)
                b[i] ^= mask
                with self.subTest(offset=i, mask=mask):
                    with self.assertRaises(fsec.FsecError):
                        fsec.decode("pw", bytes(b), limits)

    def test_wrong_password_same_code(self):
        blob = fsec.encode("pw", b"x", fsec.COMP_NONE, TINY, SALT, NONCE)
        for bad in ("pw ", "PW", "", "pw\x00"):
            with self.assertRaises(fsec.FsecError) as ctx:
                fsec.decode(bad, blob)
            self.assertEqual(ctx.exception.code, fsec.E_TAG)

    def test_aad_covers_header(self):
        """header 被改（即使改成“合法”的另一算法）也必须认证失败，而不是静默解错。"""
        blob = bytearray(fsec.encode("pw", b"x" * 100, fsec.COMP_ZSTD, TINY, SALT, NONCE))
        blob[6] = fsec.COMP_GZIP  # comp 改成 gzip
        with self.assertRaises(fsec.FsecError) as ctx:
            fsec.decode("pw", bytes(blob))
        self.assertEqual(ctx.exception.code, fsec.E_TAG)


class TestDecompress(unittest.TestCase):
    def test_trailing_and_truncated_inner_streams(self):
        import lzma
        import zlib

        import zstandard as zstd

        good_z = zstd.ZstdCompressor(level=3).compress(b"hello" * 10)
        good_x = lzma.compress(b"hello" * 10, format=lzma.FORMAT_XZ, preset=6)
        raw_deflate = zlib.compress(b"hello" * 10, 6)[2:-4]
        good_g = bytes.fromhex("1f8b0800000000000003") + raw_deflate

        cases = [
            (fsec.COMP_ZSTD, good_z + b"JUNK"),
            (fsec.COMP_ZSTD, good_z[:-3]),
            (fsec.COMP_ZSTD, b"not a zstd frame"),
            (fsec.COMP_XZ, good_x + b"JUNK"),
            (fsec.COMP_XZ, good_x[: len(good_x) // 2]),
            (fsec.COMP_XZ, b"not xz"),
            (fsec.COMP_GZIP, good_g + b"JUNK"),
            (fsec.COMP_GZIP, b"not gzip"),
        ]
        for comp, payload in cases:
            with self.subTest(comp=comp, n=len(payload)):
                blob = fsec.encode_raw("pw", payload, comp, TINY, SALT, NONCE)
                with self.assertRaises(fsec.FsecError) as ctx:
                    fsec.decode("pw", blob)
                self.assertEqual(ctx.exception.code, fsec.E_DECOMP)

    def test_zstd_unknown_content_size_is_accepted(self):
        """无 content_size 的帧（UINT64_MAX 哨兵）不能被误判成超限。"""
        import zstandard as zstd

        payload = zstd.ZstdCompressor(level=3, write_content_size=False).compress(b"hi" * 50)
        blob = fsec.encode_raw("pw", payload, fsec.COMP_ZSTD, TINY, SALT, NONCE)
        self.assertEqual(fsec.decode("pw", blob), b"hi" * 50)

    def test_zstd_declared_size_over_limit(self):
        """帧头声明 50 MiB、策略上限 1 MiB：必须在解压前就 E_LIMIT。"""
        import time as _t

        import zstandard as zstd

        bomb = zstd.ZstdCompressor(level=3).compress(b"\x00" * (50 * 1024 * 1024))
        blob = fsec.encode_raw("pw", bomb, fsec.COMP_ZSTD, TINY, SALT, NONCE)
        t0 = _t.time()
        with self.assertRaises(fsec.FsecError) as ctx:
            fsec.decode("pw", blob, fsec.Limits(max_output=1024 * 1024))
        self.assertEqual(ctx.exception.code, fsec.E_LIMIT)
        self.assertLess(_t.time() - t0, 1.0, "预检必须在解压前完成")

    def test_bomb_hits_output_limit(self):
        import zstandard as zstd

        bomb = zstd.ZstdCompressor(level=3).compress(b"\x00" * (8 * 1024 * 1024))
        blob = fsec.encode_raw("pw", bomb, fsec.COMP_ZSTD, TINY, SALT, NONCE)
        limits = fsec.Limits(max_output=1024 * 1024)
        with self.assertRaises(fsec.FsecError) as ctx:
            fsec.decode("pw", blob, limits)
        self.assertEqual(ctx.exception.code, fsec.E_LIMIT)

    def test_none_comp_returns_bytes(self):
        blob = fsec.encode("pw", b"\x00\x01\x02", fsec.COMP_NONE, TINY, SALT, NONCE)
        self.assertEqual(fsec.decode("pw", blob), b"\x00\x01\x02")


class TestPolicy(unittest.TestCase):
    def test_lanes_and_work_policy(self):
        base = bytearray(fsec.encode("pw", b"x", fsec.COMP_NONE, TINY, SALT, NONCE))
        b = bytearray(base); b[16] = 100
        with self.assertRaises(fsec.FsecError) as ctx:
            fsec.decode("pw", bytes(b))
        self.assertEqual(ctx.exception.code, fsec.E_LIMIT)

        b = bytearray(base); b[12:16] = (100000).to_bytes(4, "little")  # time 巨大
        with self.assertRaises(fsec.FsecError) as ctx:
            fsec.decode("pw", bytes(b))
        self.assertEqual(ctx.exception.code, fsec.E_LIMIT)

    def test_mem_policy(self):
        heavy = fsec.KdfParams(mem_kib=65536, time=1, lanes=1)
        blob = fsec.encode("pw", b"x", fsec.COMP_NONE, heavy, SALT, NONCE)
        with self.assertRaises(fsec.FsecError) as ctx:
            fsec.decode("pw", blob, fsec.Limits(max_mem_kib=32768))
        self.assertEqual(ctx.exception.code, fsec.E_LIMIT)
        # 允许时必须成功
        self.assertEqual(fsec.decode("pw", blob, fsec.Limits(max_mem_kib=65536)), b"x")


class TestDeterminism(unittest.TestCase):
    def test_encode_is_reproducible_with_fixed_nonce(self):
        a = fsec.encode("pw", b"data" * 100, fsec.COMP_ZSTD, TINY, SALT, NONCE)
        b = fsec.encode("pw", b"data" * 100, fsec.COMP_ZSTD, TINY, SALT, NONCE)
        self.assertEqual(a, b)

    def test_decode_is_deterministic(self):
        blob = fsec.encode("pw", b"data" * 100, fsec.COMP_XZ, TINY, SALT, NONCE)
        outs = {fsec.decode("pw", blob) for _ in range(3)}
        self.assertEqual(len(outs), 1)

    def test_gzip_and_zstd_frames_are_canonical(self):
        import zstandard as zstd

        gz = fsec._compress(fsec.COMP_GZIP, b"x")
        self.assertEqual(gz[:10].hex(), "1f8b0800000000000003")
        z = fsec._compress(fsec.COMP_ZSTD, b"x")
        # 无 checksum（第 4 字节的 bit2 不应置位）、单帧
        self.assertEqual(z[:4].hex(), "28b52ffd")
        self.assertEqual(int.from_bytes(z[4:5], "little") & 0x04, 0)


class TestCLI(unittest.TestCase):
    def setUp(self):
        self.blob = fsec.encode("pw", "你好 FSEC".encode(), fsec.COMP_ZSTD, TINY, SALT, NONCE)
        self.path = os.path.join(HERE, "_cli_test.bin")
        with open(self.path, "wb") as fh:
            fh.write(self.blob)

    def tearDown(self):
        for p in (self.path, self.path + ".out"):
            if os.path.exists(p):
                os.remove(p)

    def test_info(self):
        r = subprocess.run([sys.executable, "fsec.py", "info", self.path],
                           cwd=HERE, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("comp=zstd", r.stdout)

    def test_decode_roundtrip(self):
        out = self.path + ".out"
        r = subprocess.run([sys.executable, "fsec.py", "decode", self.path, "-o", out,
                            "-p", "pw"], cwd=HERE, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out, "rb") as fh:
            self.assertEqual(fh.read(), "你好 FSEC".encode())

    def test_decode_failure_exit_code(self):
        r = subprocess.run([sys.executable, "fsec.py", "decode", self.path, "-p", "bad"],
                           cwd=HERE, capture_output=True, text=True)
        self.assertEqual(r.returncode, 3)
        self.assertIn("E_TAG", r.stderr)
        self.assertEqual(r.stdout, "")

    def test_info_invalid(self):
        with open(self.path, "wb") as fh:
            fh.write(b"nope")
        r = subprocess.run([sys.executable, "fsec.py", "info", self.path],
                           cwd=HERE, capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("E_TRUNC_HEADER", r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
