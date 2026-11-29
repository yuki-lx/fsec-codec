"""FSEC-1 reference codec (decoder-first).

Spec: ./SPEC.md  — 本文件的每个常量都必须与 SPEC 一致。
只依赖 argon2-cffi / cryptography / zstandard，标准库提供 lzma/gzip(zlib)。
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

import zstandard as zstd
from argon2.low_level import Type as Argon2Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"FSEC"
VERSION = 1
HEADER_LEN = 84
AAD_LEN = 68  # magic..nonce，不含 tag

BUILTIN_SALT = bytes(range(32))  # SPEC §3
HKDF_INFO_PREFIX = b"FSEC1/kdf"

COMP_NONE, COMP_ZSTD, COMP_XZ, COMP_GZIP = 0, 1, 2, 3
GZIP_HEADER = bytes.fromhex("1f8b0800000000000003")  # SPEC §5
COMP_NAMES = {0: "none", 1: "zstd", 2: "xz", 3: "gzip"}
KDF_ARGON2ID = 1

ARGON2_VERSION = 0x13
ARGON2_TYPE_ID = 0x02  # Argon2id

_HDR = struct.Struct("<4sBBBBIIBBBBB3s32s12s16s")

# 错误码（SPEC §6）
E_TRUNC_HEADER = "E_TRUNC_HEADER"
E_MAGIC = "E_MAGIC"
E_VERSION = "E_VERSION"
E_FLAGS = "E_FLAGS"
E_COMP = "E_COMP"
E_KDF = "E_KDF"
E_PARAMS = "E_PARAMS"
E_LIMIT = "E_LIMIT"
E_TAG = "E_TAG"
E_DECOMP = "E_DECOMP"


class FsecError(Exception):
    """携带规范性错误码的异常。"""

    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


@dataclass(frozen=True)
class KdfParams:
    mem_kib: int = 65536
    time: int = 3
    lanes: int = 4
    threads: int = 0  # 0 = 同 lanes
    tag_len: int = 32
    argon2_ver: int = ARGON2_VERSION
    argon2_type: int = ARGON2_TYPE_ID


@dataclass(frozen=True)
class Limits:
    """策略上限，非格式的一部分（SPEC §7）。"""

    max_mem_kib: int = 1024 * 1024  # 1 GiB
    max_lanes: int = 64
    max_work: int = 1024 * 1024 * 16  # mem_kib * time 的预算
    max_time: int = 256  # 单看 time 的上限，防止 mem 很小、time 极大
    max_ct: int = 2**36 - 32  # GCM 单条消息上限，SPEC §4
    max_window: int = 128 * 1024 * 1024  # zstd 解压窗口上限，超出属策略问题
    max_output: int = 1024**3  # 解压后 1 GiB

    def check_kdf(self, mem_kib: int, time: int, lanes: int) -> None:
        if mem_kib > self.max_mem_kib:
            raise FsecError(E_LIMIT, f"mem_kib={mem_kib} > {self.max_mem_kib}")
        if lanes > self.max_lanes:
            raise FsecError(E_LIMIT, f"lanes={lanes} > {self.max_lanes}")
        if time > self.max_time:
            raise FsecError(E_LIMIT, f"time={time} > {self.max_time}")
        if mem_kib * time > self.max_work:
            raise FsecError(E_LIMIT, f"work={mem_kib * time} > {self.max_work}")


@dataclass(frozen=True)
class Header:
    ver: int
    flags: int
    comp: int
    kdf: int
    params: KdfParams
    salt: bytes
    nonce: bytes
    tag: bytes
    raw_aad: bytes  # header[0:68]


def parse_header(blob: bytes, limits: Limits | None = None) -> Header:
    """只做头部校验，不消耗 KDF。错误顺序与 SPEC §6 一致。"""
    limits = limits or Limits()
    if len(blob) < HEADER_LEN:
        raise FsecError(E_TRUNC_HEADER, f"{len(blob)} < {HEADER_LEN}")
    (magic, ver, flags, comp, kdf, mem_kib, time, lanes, threads,
     tag_len, a2ver, a2type, reserved, salt, nonce, tag) = _HDR.unpack_from(blob, 0)

    if magic != MAGIC:
        raise FsecError(E_MAGIC, magic.hex())
    if ver != VERSION:
        raise FsecError(E_VERSION, str(ver))
    if flags != 0:
        raise FsecError(E_FLAGS, f"0x{flags:02x}")
    if comp not in COMP_NAMES:
        raise FsecError(E_COMP, str(comp))
    if kdf != KDF_ARGON2ID:
        raise FsecError(E_KDF, str(kdf))

    # E_PARAMS：所有字段统一在同一个码下报告
    if reserved != b"\x00\x00\x00":
        raise FsecError(E_PARAMS, "reserved != 0")
    if not (8 <= mem_kib <= 4 * 1024 * 1024):
        raise FsecError(E_PARAMS, f"mem_kib={mem_kib}")
    if time < 1:
        raise FsecError(E_PARAMS, f"time={time}")
    if lanes < 1:
        raise FsecError(E_PARAMS, f"lanes={lanes}")
    if mem_kib < 8 * lanes:
        raise FsecError(E_PARAMS, f"mem_kib={mem_kib} < 8*lanes={8 * lanes}")
    if threads != 0 and threads != lanes:
        raise FsecError(E_PARAMS, f"threads={threads} lanes={lanes}")
    if tag_len != 32:
        raise FsecError(E_PARAMS, f"tag_len={tag_len}")
    if a2ver != ARGON2_VERSION:
        raise FsecError(E_PARAMS, f"argon2_ver=0x{a2ver:02x}")
    if a2type != ARGON2_TYPE_ID:
        raise FsecError(E_PARAMS, f"argon2_type={a2type}")

    limits.check_kdf(mem_kib, time, lanes)
    if len(blob) - HEADER_LEN > limits.max_ct:
        raise FsecError(E_LIMIT, "ciphertext too large")

    return Header(
        ver=ver, flags=flags, comp=comp, kdf=kdf,
        params=KdfParams(mem_kib, time, lanes, threads, tag_len, a2ver, a2type),
        salt=salt, nonce=nonce, tag=tag, raw_aad=bytes(blob[:AAD_LEN]),
    )


def derive_key(password: str, hdr: Header) -> bytes:
    """SPEC §3。password 按原样 UTF-8，不做归一化。"""
    try:
        pw = password.encode("utf-8")
    except UnicodeEncodeError:
        raise FsecError(E_PARAMS, "password 不是合法 UTF-8 字符串") from None
    p = hdr.params
    try:
        kdf_out = hash_secret_raw(
            secret=pw,
            salt=hdr.salt + BUILTIN_SALT,
            time_cost=p.time,
            memory_cost=p.mem_kib,
            parallelism=p.lanes,
            hash_len=32,
            type=Argon2Type.ID,
            version=ARGON2_VERSION,
        )
    except Exception as exc:  # 底层库拒绝合法头参数时也必须映射成规范错误码
        raise FsecError(E_PARAMS, f"argon2 拒绝参数: {exc}") from None
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"\x00" * 32,
        info=HKDF_INFO_PREFIX + hdr.raw_aad,
    ).derive(kdf_out)


def _decompress(comp: int, data: bytes, limits: "Limits") -> bytes:
    limit = limits.max_output
    if comp == COMP_NONE:
        if len(data) > limit:
            raise FsecError(E_LIMIT, "plaintext too large")
        return data

    if comp == COMP_ZSTD:
        try:
            fp = zstd.get_frame_parameters(data)
        except zstd.ZstdError as exc:
            raise FsecError(E_DECOMP, f"zstd: bad frame header ({exc})") from None
        # 先看帧头声明的尺寸/窗口：炸弹在这里就被挡住，一行都不用解
        # 未知长度用 UINT64_MAX 表示；0 是空帧
        cs = fp.content_size
        if cs not in (0, 0xFFFFFFFFFFFFFFFF) and cs > limit:
            raise FsecError(E_LIMIT, f"zstd content_size={cs} > {limit}")
        if fp.window_size > limits.max_window:
            raise FsecError(E_LIMIT, f"zstd window={fp.window_size} > {limits.max_window}")
        out = bytearray()
        obj = zstd.ZstdDecompressor(max_window_size=limits.max_window).decompressobj()
        end = 0
        try:
            while end < len(data) and not obj.eof:
                start, end = end, min(end + 4096, len(data))
                out += obj.decompress(data[start:end])
                if len(out) > limit:
                    raise FsecError(E_LIMIT, "zstd output exceeds limit")
            if not obj.eof:
                raise FsecError(E_DECOMP, "zstd: truncated frame")
            if obj.unused_data or data[end:]:
                raise FsecError(E_DECOMP, "zstd: trailing data")
        except zstd.ZstdError as exc:
            raise FsecError(E_DECOMP, f"zstd: {exc}") from None
        return bytes(out)

    if comp == COMP_XZ:
        import lzma

        dec = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
        try:
            out = dec.decompress(data, max_length=limit + 1)
        except lzma.LZMAError as exc:
            raise FsecError(E_DECOMP, f"xz: {exc}") from None
        if len(out) > limit:
            raise FsecError(E_LIMIT, "xz output exceeds limit")
        if not dec.eof:
            raise FsecError(E_DECOMP, "xz: truncated stream")
        if dec.unused_data:
            raise FsecError(E_DECOMP, "xz: trailing data")
        return out

    if comp == COMP_GZIP:
        if data[:10] != GZIP_HEADER:
            raise FsecError(E_DECOMP, "gzip: 头部不是规范字节")
        obj = zlib.decompressobj(31)
        try:
            out = obj.decompress(data, limit + 1)
        except zlib.error as exc:
            raise FsecError(E_DECOMP, f"gzip: {exc}") from None
        if len(out) > limit:
            raise FsecError(E_LIMIT, "gzip output exceeds limit")
        if not obj.eof:
            raise FsecError(E_DECOMP, "gzip: truncated member")
        if obj.unused_data:
            raise FsecError(E_DECOMP, "gzip: trailing data")
        return out

    raise FsecError(E_COMP, str(comp))


def decode(password: str, blob: bytes, limits: Limits | None = None) -> bytes:
    """完整解码：头校验 → KDF → GCM → 解压。失败抛 FsecError。"""
    limits = limits or Limits()
    hdr = parse_header(blob, limits)
    key = derive_key(password, hdr)
    ct = bytes(blob[HEADER_LEN:])
    try:
        compressed = AESGCM(key).decrypt(hdr.nonce, ct + hdr.tag, hdr.raw_aad)
    except Exception:
        raise FsecError(E_TAG, "authentication failed") from None
    return _decompress(hdr.comp, compressed, limits)


# ---------------------------------------------------------------- 编码（仅用于造测试向量）

def _compress(comp: int, data: bytes) -> bytes:
    if comp == COMP_NONE:
        return data
    if comp == COMP_ZSTD:
        return zstd.ZstdCompressor(
            level=3, write_checksum=False, write_content_size=True, write_dict_id=False
        ).compress(data)
    if comp == COMP_XZ:
        import lzma

        return lzma.compress(data, format=lzma.FORMAT_XZ, preset=6, check=lzma.CHECK_CRC64)
    if comp == COMP_GZIP:
        # 手写 10 字节头 + raw deflate：不依赖 zlib 编译期的 OS_CODE，
        # 否则 Windows 上会产出 OS=0x0b 的头，与 SPEC §5 不符。
        co = zlib.compressobj(6, zlib.DEFLATED, -15)
        body = co.compress(data) + co.flush()
        return (GZIP_HEADER + body
                + struct.pack("<II", zlib.crc32(data) & 0xFFFFFFFF,
                              len(data) & 0xFFFFFFFF))
    raise ValueError(comp)


def encode(password: str, plaintext: bytes, comp: int = COMP_ZSTD,
           params: KdfParams | None = None, salt: bytes | None = None,
           nonce: bytes | None = None) -> bytes:
    """仅供测试/造向量。salt/nonce 必须显式给出才能得到可复现字节。"""
    import os

    params = params or KdfParams()
    salt = salt if salt is not None else os.urandom(32)
    nonce = nonce if nonce is not None else os.urandom(12)
    if len(salt) != 32 or len(nonce) != 12:
        raise ValueError("salt 必须 32 字节，nonce 必须 12 字节")
    if params.tag_len != 32 or params.argon2_ver != ARGON2_VERSION \
            or params.argon2_type != ARGON2_TYPE_ID:
        raise ValueError("encoder 只生成 tag_len=32 / argon2 v0x13 / id 的合法组合")

    head = _HDR.pack(MAGIC, VERSION, 0, comp, KDF_ARGON2ID,
                     params.mem_kib, params.time, params.lanes, params.threads,
                     params.tag_len, params.argon2_ver, params.argon2_type,
                     b"\x00\x00\x00", salt, nonce, b"\x00" * 16)
    aad = head[:AAD_LEN]
    tmp = Header(VERSION, 0, comp, KDF_ARGON2ID, params, salt, nonce, b"", aad)
    key = derive_key(password, tmp)
    ct_tag = AESGCM(key).encrypt(nonce, _compress(comp, plaintext), aad)
    return head[:AAD_LEN] + ct_tag[-16:] + ct_tag[:-16]


def decode_file(path: str, password: str, limits: Limits | None = None) -> bytes:
    with open(path, "rb") as fh:
        return decode(password, fh.read(), limits)


def _main(argv: list[str]) -> int:
    import argparse
    import getpass
    import hashlib
    import sys

    ap = argparse.ArgumentParser(prog="fsec", description="FSEC-1 decoder")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("decode", help="解密并输出明文")
    d.add_argument("input")
    d.add_argument("-o", "--output")
    d.add_argument("-p", "--password", help="不给则交互读取")
    d.add_argument("--max-mem-kib", type=int, default=Limits.max_mem_kib)
    i = sub.add_parser("info", help="只打印头部信息，不跑 KDF")
    i.add_argument("input")
    a = ap.parse_args(argv)

    if a.cmd == "info":
        blob = open(a.input, "rb").read()
        try:
            h = parse_header(blob)
        except FsecError as exc:
            print(f"INVALID {exc.code} {exc.detail}", file=sys.stderr)
            return 2
        p = h.params
        print(f"ver={h.ver} comp={COMP_NAMES[h.comp]} kdf=argon2id")
        print(f"mem_kib={p.mem_kib} time={p.time} lanes={p.lanes} tag_len={p.tag_len}")
        print(f"salt={h.salt.hex()}")
        print(f"nonce={h.nonce.hex()}")
        print(f"tag={h.tag.hex()}")
        print(f"ct_len={len(blob) - HEADER_LEN}  aad_sha256={hashlib.sha256(h.raw_aad).hexdigest()}")
        return 0

    pw = a.password if a.password is not None else getpass.getpass("password: ")
    try:
        pt = decode_file(a.input, pw, Limits(max_mem_kib=a.max_mem_kib))
    except FsecError as exc:
        print(f"FAIL {exc.code} {exc.detail}", file=sys.stderr)
        return 3
    if a.output:
        with open(a.output, "wb") as fh:
            fh.write(pt)
        print(f"OK {len(pt)} bytes -> {a.output}")
    else:
        sys.stdout.buffer.write(pt)
    return 0


if __name__ == "__main__":
    import sys

    raise SystemExit(_main(sys.argv[1:]))


def encode_raw(password: str, payload: bytes, comp: int = COMP_ZSTD,
               params: KdfParams | None = None, salt: bytes | None = None,
               nonce: bytes | None = None) -> bytes:
    """仅供测试：把 payload 原样当作“压缩后的明文”加密，不做压缩。

    用于构造 E_DECOMP / E_LIMIT 这类需要刻意畸形内部载荷的用例。
    """
    import os

    params = params or KdfParams()
    salt = salt if salt is not None else os.urandom(32)
    nonce = nonce if nonce is not None else os.urandom(12)
    head = _HDR.pack(MAGIC, VERSION, 0, comp, KDF_ARGON2ID,
                     params.mem_kib, params.time, params.lanes, params.threads,
                     params.tag_len, params.argon2_ver, params.argon2_type,
                     b"\x00\x00\x00", salt, nonce, b"\x00" * 16)
    aad = head[:AAD_LEN]
    tmp = Header(VERSION, 0, comp, KDF_ARGON2ID, params, salt, nonce, b"", aad)
    key = derive_key(password, tmp)
    ct_tag = AESGCM(key).encrypt(nonce, payload, aad)
    return aad + ct_tag[-16:] + ct_tag[:-16]
