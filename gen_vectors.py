"""生成 vectors.json：固定 salt/nonce/params，产出可逐字节比对的向量。

任何独立实现只要对同一组 (password, salt, nonce, params, comp, plaintext)
算出相同的 header / ct / tag，即认为满足 SPEC §8。
"""

from __future__ import annotations

import hashlib
import json
import os
import platform

import fsec

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors.json")

def _salt_for(name: str) -> bytes:
    """每个向量独立的 salt：避免“同一 key + 同一 nonce”的反面示范（见 audit G9）。"""
    return hashlib.sha256(b"salt:" + name.encode()).digest()


def _nonce_for(name: str) -> bytes:
    return hashlib.sha256(b"nonce:" + name.encode()).digest()[:12]
PW = "correct horse 电池 staple"

SMALL = fsec.KdfParams(mem_kib=32768, time=2, lanes=2)
HEAVY = fsec.KdfParams(mem_kib=262144, time=3, lanes=4)

CASES = [
    ("empty-zstd", fsec.COMP_ZSTD, SMALL, b""),
    ("one-byte-none", fsec.COMP_NONE, SMALL, b"\x00"),
    ("text-zstd", fsec.COMP_ZSTD, SMALL, ("FSEC-1 可复现测试。\n" * 64).encode()),
    ("text-xz", fsec.COMP_XZ, SMALL, ("FSEC-1 可复现测试。\n" * 64).encode()),
    ("text-gzip", fsec.COMP_GZIP, SMALL, ("FSEC-1 可复现测试。\n" * 64).encode()),
    ("binary-xz", fsec.COMP_XZ, SMALL, bytes(range(256)) * 8),
    ("incompressible-32k-gzip", fsec.COMP_GZIP, SMALL,
     b"".join(hashlib.sha256(b"blk" + i.to_bytes(4, "little")).digest() for i in range(1024))),
    ("heavy-256m-zstd", fsec.COMP_ZSTD, HEAVY, b"phone profile\n" * 100),
]


def _versions() -> dict:
    from importlib.metadata import version

    def v(name: str) -> str:
        try:
            return version(name)
        except Exception:
            return "?"

    return {"python": platform.python_version(), "zstandard": v("zstandard"),
            "argon2-cffi": v("argon2"), "cryptography": v("cryptography"),
            "note": "ct_sha256 绑定本表版本；跨库只要求可解码，不要求 ct 位流一致（SPEC §8）"}


def build() -> dict:
    vectors, blobs = [], {}
    for name, comp, params, pt in CASES:
        salt, nonce = _salt_for(name), _nonce_for(name)
        blob = fsec.encode(PW, pt, comp, params, salt=salt, nonce=nonce)
        hdr = fsec.parse_header(blob)
        entry = {
            "name": name,
            "password": PW,
            "comp": comp,
            "params": {"mem_kib": params.mem_kib, "time": params.time,
                       "lanes": params.lanes, "threads": params.threads},
            "salt_hex": salt.hex(),
            "nonce_hex": nonce.hex(),
            "header_hex": blob[: fsec.HEADER_LEN].hex(),
            "aad_sha256": hashlib.sha256(blob[: fsec.AAD_LEN]).hexdigest(),
            "tag_hex": hdr.tag.hex(),
            "ct_len": len(blob) - fsec.HEADER_LEN,
            "ct_sha256": hashlib.sha256(blob[fsec.HEADER_LEN:]).hexdigest(),
            "file_sha256": hashlib.sha256(blob).hexdigest(),
            "plaintext_len": len(pt),
            "plaintext_sha256": hashlib.sha256(pt).hexdigest(),
            "plaintext_hex": pt.hex(),
        }
        vectors.append(entry)
        blobs[name] = blob

    good = blobs["text-zstd"]

    def mut(patch: dict) -> str:
        b = bytearray(good)
        for (off, size), val in patch.items():
            b[off:off + size] = val.to_bytes(size, "little")
        return bytes(b).hex()

    def case(name: str, blob: bytes, codes: list[str], password: str = PW,
             limits: dict | None = None) -> dict:
        c = {"name": name, "codes_allowed": codes, "password": password,
             "blob_hex": blob.hex()}
        if limits:
            c["limits"] = limits
        return c

    errors = [
        # ---- 头部结构
        case("truncated-header", good[:83], [fsec.E_TRUNC_HEADER]),
        case("empty-file", b"", [fsec.E_TRUNC_HEADER]),
        case("bad-magic", bytes.fromhex(mut({(0, 1): 0x00})), [fsec.E_MAGIC]),
        case("bad-version", bytes.fromhex(mut({(4, 1): 2})), [fsec.E_VERSION]),
        case("bad-flags", bytes.fromhex(mut({(5, 1): 1})), [fsec.E_FLAGS]),
        case("bad-comp", bytes.fromhex(mut({(6, 1): 9})), [fsec.E_COMP]),
        case("bad-kdf", bytes.fromhex(mut({(7, 1): 2})), [fsec.E_KDF]),
        case("bad-mem-low", bytes.fromhex(mut({(8, 4): 0})), [fsec.E_PARAMS]),
        case("bad-time-zero", bytes.fromhex(mut({(12, 4): 0})), [fsec.E_PARAMS]),
        case("bad-lanes-zero", bytes.fromhex(mut({(16, 1): 0})), [fsec.E_PARAMS]),
        case("bad-threads", bytes.fromhex(mut({(17, 1): 3})), [fsec.E_PARAMS]),
        case("bad-tag-len", bytes.fromhex(mut({(18, 1): 16})), [fsec.E_PARAMS]),
        case("bad-argon2-version", bytes.fromhex(mut({(19, 1): 0x10})), [fsec.E_PARAMS]),
        case("bad-argon2-type", bytes.fromhex(mut({(20, 1): 0x00})), [fsec.E_PARAMS]),
        case("bad-reserved", bytes.fromhex(mut({(21, 1): 0xFF})), [fsec.E_PARAMS]),
        # mem=8 且 lanes=200：§2 范围内但违反 mem ≥ 8·lanes
        case("mem-lanes-inconsistent", bytes.fromhex(
            mut({(8, 4): 8, (16, 1): 200})), [fsec.E_PARAMS],
             limits={"max_lanes": 255}),
        # ---- 认证
        case("tampered-comp-in-aad", bytes.fromhex(mut({(6, 1): fsec.COMP_GZIP})),
             [fsec.E_TAG]),
        case("tampered-salt", bytes.fromhex(mut({(24, 1): 0xC0})), [fsec.E_TAG]),
        case("tampered-tag", bytes.fromhex(mut({(68, 1): 0x01})), [fsec.E_TAG]),
        case("tampered-ct", bytes(good[:fsec.HEADER_LEN]) + bytes([good[fsec.HEADER_LEN] ^ 0x01])
             + good[fsec.HEADER_LEN + 1:], [fsec.E_TAG]),
        case("appended-byte", good + b"\x00", [fsec.E_TAG]),
        case("wrong-password", good, [fsec.E_TAG], password="definitely-not-the-password"),
        # ---- 解压严格性（G13）
        case("decomp-zstd-trailing",
             fsec.encode_raw(PW, fsec._compress(fsec.COMP_ZSTD, b"hello" * 20) + b"JUNK",
                             fsec.COMP_ZSTD, SMALL, _salt_for("aux"), _nonce_for("aux")), [fsec.E_DECOMP]),
        case("decomp-zstd-truncated",
             fsec.encode_raw(PW, fsec._compress(fsec.COMP_ZSTD, b"hello" * 20)[:-4],
                             fsec.COMP_ZSTD, SMALL, _salt_for("aux"), _nonce_for("aux")), [fsec.E_DECOMP]),
        case("decomp-xz-garbage",
             fsec.encode_raw(PW, b"not an xz stream", fsec.COMP_XZ, SMALL, _salt_for("aux"), _nonce_for("aux")),
             [fsec.E_DECOMP]),
        case("decomp-xz-trailing",
             fsec.encode_raw(PW, fsec._compress(fsec.COMP_XZ, b"hello" * 20) + b"JUNK",
                             fsec.COMP_XZ, SMALL, _salt_for("aux"), _nonce_for("aux")), [fsec.E_DECOMP]),
        case("decomp-gzip-bad-header",
             fsec.encode_raw(PW, b"\x1f\x8b\x08\x00" + b"\x00" * 4 + b"\x00\xff"
                             + fsec._compress(fsec.COMP_GZIP, b"hello" * 20)[10:],
                             fsec.COMP_GZIP, SMALL, _salt_for("aux"), _nonce_for("aux")), [fsec.E_DECOMP]),
        case("decomp-gzip-trailing",
             fsec.encode_raw(PW, fsec._compress(fsec.COMP_GZIP, b"hello" * 20) + b"JUNK",
                             fsec.COMP_GZIP, SMALL, _salt_for("aux"), _nonce_for("aux")), [fsec.E_DECOMP]),
        # ---- 策略上限（G13）
        case("limit-output",
             fsec.encode_raw(PW, fsec._compress(fsec.COMP_ZSTD, b"\x00" * (8 * 1024 * 1024)),
                             fsec.COMP_ZSTD, SMALL, _salt_for("aux"), _nonce_for("aux")), [fsec.E_LIMIT],
             limits={"max_output": 1024 * 1024}),
        case("limit-ct", good, [fsec.E_LIMIT], limits={"max_ct": 10}),
        case("limit-mem", bytes.fromhex(mut({(8, 4): 3 * 1024 * 1024})), [fsec.E_LIMIT]),
        # ---- 多故障优先级（G13）
        case("precedence-flags-over-all",
             bytes.fromhex(mut({(5, 1): 1, (6, 1): 9, (7, 1): 2, (8, 4): 0})),
             [fsec.E_FLAGS]),
        case("precedence-comp-over-kdf",
             bytes.fromhex(mut({(6, 1): 9, (7, 1): 2, (8, 4): 0})), [fsec.E_COMP]),
        case("precedence-kdf-over-params",
             bytes.fromhex(mut({(7, 1): 2, (8, 4): 0})), [fsec.E_KDF]),
        case("precedence-params-over-limit",
             bytes.fromhex(mut({(8, 4): 0, (16, 1): 200})), [fsec.E_PARAMS]),
    ]

    return {
        "format": "FSEC-1",
        "spec_version": "1.1",
        "spec_sha256": hashlib.sha256(
            open(os.path.join(os.path.dirname(OUT), "SPEC.md"), "rb").read()).hexdigest(),
        "builtin_salt_hex": fsec.BUILTIN_SALT.hex(),
        "hkdf_info_prefix_hex": fsec.HKDF_INFO_PREFIX.hex(),
        "gzip_header_hex": fsec.GZIP_HEADER.hex(),
        "header_len": fsec.HEADER_LEN,
        "aad_len": fsec.AAD_LEN,
        "toolchain": _versions(),
        "vectors": vectors,
        "error_cases": errors,
        "note": "salt/nonce/params 已固定；实现只需复算 header/ct/tag 的 sha256 与明文 sha256。",
    }


def main() -> None:
    data = build()
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1, sort_keys=False)
        fh.write("\n")
    print(f"wrote {OUT}: {len(data['vectors'])} vectors, {len(data['error_cases'])} error cases")
    for v in data["vectors"]:
        print(f"  {v['name']:<24} comp={v['comp']} ct={v['ct_len']:<7} {v['file_sha256'][:16]}")


if __name__ == "__main__":
    main()
