"""FSEC-1 independent decoder.

Written from SPEC.md (v1, 2026-11-28) ONLY.  No reference implementation
(`fsec.py`), vector generator, test suite or REPORT.md was read.

Every non-obvious decision carries a comment `# AMBIGUITY:` when SPEC.md does
not determine it; all of them are collected in RESULT.md.

Layout (SPEC §1/§2):
    magic 4 | ver 1 | flags 1 | comp 1 | kdf 1 | params 16 | salt 32 |
    nonce 12 | tag 16 | ct ..        total fixed part = 84 bytes
"""

from __future__ import annotations

import hashlib
import lzma
import struct
import zlib
from dataclasses import dataclass
from typing import Optional

# ---------------------------------------------------------------- constants

MAGIC = b"FSEC"
HEADER_LEN = 84
AAD_LEN = 68
SALT_LEN = 32
NONCE_LEN = 12
TAG_LEN = 16

# SPEC §3: normative built-in salt, i.e. bytes(range(32)).
BUILTIN_SALT = bytes(range(32))
HKDF_INFO_PREFIX = b"FSEC1/kdf"

# SPEC §6 error codes -- part of the interface contract.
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

COMP_NONE, COMP_ZSTD, COMP_XZ, COMP_GZIP = 0, 1, 2, 3

# SPEC §2 gzip: the 10-byte header MUST be exactly this.
GZIP_HEADER = bytes.fromhex("1f8b0800000000000003")


class FsecError(Exception):
    """Decode failure carrying one of the SPEC §6 codes."""

    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


# ------------------------------------------------------------------ policy

@dataclass(frozen=True)
class Policy:
    """SPEC §7 caller policy.  The values below are the SHOULD defaults.

    Note: SPEC §7 says the *initial* mem_kib check (SPEC §2, <= 4 GiB) is a
    format rule and the policy limit is separate.  Both are enforced; the
    format rule wins because §6 requires complete header validation first.
    """

    max_mem_kib: int = 1_048_576
    max_lanes: int = 64
    # 16 GiB*次 expressed in KiB*次: 16 * 1024 * 1024 KiB * iterations.
    max_mem_time: int = 16 * 1024 * 1024
    # SPEC v1.1 §7: ct <= 2^36-32 bytes, i.e. the AES-GCM single-message bound
    # (2^39-256 bits / 8).  v1.0 said 64 GiB here, 32 bytes too large (G10).
    max_ct: int = (1 << 36) - 32
    max_output: int = 1 * 1024 * 1024 * 1024     # 1 GiB


# ------------------------------------------------------------------- header

@dataclass(frozen=True)
class Header:
    comp: int
    kdf: int
    mem_kib: int
    time: int
    lanes: int
    threads: int
    tag_len: int
    argon2_ver: int
    argon2_type: int
    salt: bytes
    nonce: bytes
    tag: bytes

    def to_bytes(self) -> bytes:
        b = bytearray()
        b += MAGIC
        b += bytes([1, 0, self.comp, self.kdf])          # ver, flags, comp, kdf
        b += struct.pack("<II", self.mem_kib, self.time)  # u32 LE each
        b += bytes([self.lanes, self.threads, self.tag_len,
                    self.argon2_ver, self.argon2_type])
        b += b"\x00\x00\x00"                             # reserved[3]
        b += self.salt + self.nonce + self.tag
        if len(b) != HEADER_LEN:
            raise AssertionError(f"header length {len(b)} != {HEADER_LEN}")
        return bytes(b)

    @property
    def aad(self) -> bytes:
        """SPEC §3: AAD = header[0:68] (magic..nonce, tag excluded)."""
        return self.to_bytes()[:AAD_LEN]

    @property
    def ct_offset(self) -> int:
        return HEADER_LEN


def parse_header(data: bytes) -> Header:
    """Full header validation, in the order mandated by SPEC §6.

    E_TRUNC_HEADER -> E_MAGIC -> E_VERSION -> E_FLAGS -> E_COMP -> E_KDF ->
    E_PARAMS.  Nothing expensive (KDF) may happen before this returns.
    """
    if len(data) < HEADER_LEN:
        raise FsecError(E_TRUNC_HEADER, f"{len(data)} < {HEADER_LEN}")

    h = data[:HEADER_LEN]
    if h[0:4] != MAGIC:
        raise FsecError(E_MAGIC, h[0:4].hex())
    if h[4] != 0x01:
        raise FsecError(E_VERSION, f"ver={h[4]:#04x}")
    if h[5] != 0x00:
        raise FsecError(E_FLAGS, f"flags={h[5]:#04x}")

    comp = h[6]
    if comp not in (COMP_NONE, COMP_ZSTD, COMP_XZ, COMP_GZIP):
        raise FsecError(E_COMP, f"comp={comp}")

    kdf = h[7]
    if kdf != 0x01:
        raise FsecError(E_KDF, f"kdf={kdf}")

    mem_kib, time_cost = struct.unpack_from("<II", h, 8)
    lanes = h[16]
    threads = h[17]
    tag_len = h[18]
    argon2_ver = h[19]
    argon2_type = h[20]
    reserved = h[21:24]

    # SPEC §2 field ranges.  All violations collapse to one code (E_PARAMS),
    # so the relative order *inside* this group is unobservable.
    if not (8 <= mem_kib <= 4_194_304):
        raise FsecError(E_PARAMS, f"mem_kib={mem_kib}")
    # SPEC v1.1 §2: mem_kib >= 8*lanes.  This closes v1.0's G5, where the
    # format admitted headers Argon2id physically rejects (8 KiB per lane).
    if mem_kib < 8 * lanes:
        raise FsecError(E_PARAMS, f"mem_kib={mem_kib} < 8*lanes={8 * lanes}")
    if time_cost < 1:
        raise FsecError(E_PARAMS, f"time={time_cost}")
    if not (1 <= lanes <= 255):  # lanes is u8, so only 0 is reachable
        raise FsecError(E_PARAMS, f"lanes={lanes}")
    # SPEC v1.1 §4: `threads` is a pure header flag and MUST NOT stand in for
    # `lanes`; the KDF always uses parallelism = lanes (v1.0 G6).
    if threads not in (0, lanes):
        raise FsecError(E_PARAMS, f"threads={threads} lanes={lanes}")
    # SPEC v1.1 §2: `tag_len` is the KDF output length (historical name), NOT
    # the GCM tag length; the GCM tag is always 16 bytes (v1.0 G7).
    if tag_len != 32:
        raise FsecError(E_PARAMS, f"tag_len={tag_len}")
    if argon2_ver != 0x13:
        raise FsecError(E_PARAMS, f"argon2_ver={argon2_ver:#04x}")
    if argon2_type != 0x02:
        raise FsecError(E_PARAMS, f"argon2_type={argon2_type:#04x}")
    if reserved != b"\x00\x00\x00":
        raise FsecError(E_PARAMS, f"reserved={reserved.hex()}")

    return Header(
        comp=comp, kdf=kdf, mem_kib=mem_kib, time=time_cost, lanes=lanes,
        threads=threads, tag_len=tag_len, argon2_ver=argon2_ver,
        argon2_type=argon2_type,
        salt=h[24:56], nonce=h[56:68], tag=h[68:84],
    )


def check_policy(h: Header, ct_len: int, policy: Policy) -> None:
    """SPEC v1.1 §6/§7: E_LIMIT sits between E_PARAMS and the KDF.

    v1.1 pins the order (G1): format ranges from §2 are decided first, so a
    header like mem_kib = 5_000_000 is E_PARAMS and is never intercepted by a
    policy limit.  The ct-length limit is applied here, before GCM (G8), so an
    over-long blob is E_LIMIT even when it would also fail authentication.
    """
    if h.mem_kib > policy.max_mem_kib:
        raise FsecError(E_LIMIT, f"mem_kib={h.mem_kib} > {policy.max_mem_kib}")
    if h.lanes > policy.max_lanes:
        raise FsecError(E_LIMIT, f"lanes={h.lanes} > {policy.max_lanes}")
    if h.mem_kib * h.time > policy.max_mem_time:
        raise FsecError(E_LIMIT, "mem_kib*time over policy")
    if ct_len > policy.max_ct:
        raise FsecError(E_LIMIT, f"ct_len={ct_len} > {policy.max_ct}")


# ---------------------------------------------------------------- key deriv

def _encode_password(password: str) -> bytes:
    """SPEC v1.1 §4: encode the caller's string as-is.

    No normalisation, no stripping.  If it cannot be encoded (e.g. a lone
    surrogate) that is a caller error and MUST become E_PARAMS -- never
    silently rewritten with replace/ignore.
    """
    try:
        return password.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise FsecError(E_PARAMS, f"password not UTF-8 encodable: {exc}") from exc


def derive_key(password: str, h: Header) -> bytes:
    """SPEC §3: Argon2id over password||salt||BUILTIN_SALT, then HKDF-SHA256."""
    from argon2.low_level import Type, hash_secret_raw

    pwd = _encode_password(password)

    try:
        kdf_out = hash_secret_raw(
            secret=pwd,
            salt=h.salt + BUILTIN_SALT,   # 64 bytes, order fixed by §3
            time_cost=h.time,
            memory_cost=h.mem_kib,        # argon2-cffi wants KiB
            parallelism=h.lanes,
            hash_len=h.tag_len,           # == 32 per §2
            type=Type.ID,
            version=h.argon2_ver,         # 0x13
        )
    except Exception as exc:  # argon2 refuses e.g. mem < 8*lanes
        # SPEC-GAP G5: §2 admits combinations Argon2id itself rejects
        # (memory_cost must be >= 8*parallelism), e.g. mem_kib=8, lanes=255.
        # §6 has no code for "KDF cannot run on format-valid params";
        # E_PARAMS is the only defensible choice but the spec never says so.
        raise FsecError(E_PARAMS, f"argon2 rejected params: {exc}") from exc

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    # SPEC §3 step 2: salt = 32 zero bytes, info = b"FSEC1/kdf" || AAD, L=32.
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32,
                salt=b"\x00" * 32, info=HKDF_INFO_PREFIX + h.aad)
    return hkdf.derive(kdf_out)


# ---------------------------------------------------------------- AES-GCM

def aes_gcm_decrypt(key: bytes, nonce: bytes, ct: bytes, tag: bytes,
                    aad: bytes) -> bytes:
    """SPEC §4: authenticate first, never hand unauthenticated data to a
    decompressor.  Any authentication failure is E_TAG (SPEC §6)."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    try:
        return AESGCM(key).decrypt(nonce, ct + tag, aad)
    except InvalidTag:
        raise FsecError(E_TAG, "GCM authentication failed")


def aes_gcm_encrypt(key: bytes, nonce: bytes, pt: bytes, aad: bytes):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    blob = AESGCM(key).encrypt(nonce, pt, aad)
    return blob[:-TAG_LEN], blob[-TAG_LEN:]


# -------------------------------------------------------------- decompress

def _limit_or_fail(n: int, limit: int) -> None:
    if n > limit:
        raise FsecError(E_LIMIT, f"decompressed output > {limit}")


def _decompress_none(data: bytes, limit: int) -> bytes:
    """SPEC §5 comp=0: payload is the plaintext, untouched.

    SPEC v1.1 §5/§9: comp=0 output is still subject to the output limit
    (v1.0 G16); "no processing" only means no inflate step.
    """
    _limit_or_fail(len(data), limit)
    return data


def _decompress_zstd(data: bytes, limit: int) -> bytes:
    """SPEC §5 comp=1: exactly one zstd frame, nothing after it.

    SPEC v1.1 §5: encoder-side settings (level 3, checksum off, content size
    on, no dict id, no skippable frames) are producer obligations, NOT
    decoder-verifiable; the decoder's hard constraints are one frame, a clean
    end, no trailing bytes and the size cap (v1.0 G3/G4).
    """
    import zstandard as zstd

    dctx = zstd.ZstdDecompressor()
    if not hasattr(dctx, "decompressobj"):  # very old python-zstandard
        out = dctx.decompress(data)
        _limit_or_fail(len(out), limit)
        return out

    def attempt(cap):
        obj = dctx.decompressobj()
        if cap is None:
            return obj, obj.decompress(data)
        return obj, obj.decompress(data, cap)

    try:
        try:
            # Stop one byte past the cap so a bomb cannot be materialised.
            dob, out = attempt(limit + 1)
        except TypeError:  # python-zstandard too old for max_length
            dob, out = attempt(None)
    except zstd.ZstdError:
        # Could be genuine corruption *or* the library refusing to go past
        # max_length; retry uncapped once so a size stop is not misreported as
        # E_DECOMP (SPEC v1.1 §6 wants E_LIMIT there).
        try:
            dob, out = attempt(None)
        except zstd.ZstdError as exc:
            raise FsecError(E_DECOMP, f"zstd: {exc}") from exc

    # SPEC v1.1 §6: at the decompression stage E_LIMIT outranks E_DECOMP, so
    # the cap is tested before frame termination (v1.0 G17).
    _limit_or_fail(len(out), limit)

    # "未结束的流" / "尾部有多余数据" -> E_DECOMP.
    if not getattr(dob, "eof", True):
        raise FsecError(E_DECOMP, "zstd frame not terminated")
    if getattr(dob, "unused_data", b""):
        raise FsecError(E_DECOMP,
                        f"zstd trailing bytes: {len(dob.unused_data)}")
    return out


def _decompress_xz(data: bytes, limit: int) -> bytes:
    """SPEC §5 comp=2: one xz stream, FORMAT_XZ, no stream padding.

    SPEC v1.1 §5: encoder-side parameters (preset 6, check = CRC64, LZMA2)
    are producer obligations and NOT required to be verifiable on the decode
    side; the hard constraints here are one stream, a clean end and no stream
    padding (v1.0 G3).
    """
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
    out = bytearray()
    buf = data
    stalled = 0
    try:
        while True:
            if dec.eof:
                break
            if not buf:
                if dec.needs_input:
                    raise FsecError(E_DECOMP, "xz stream not terminated")
                buf = b""  # keep draining buffered output
            chunk = dec.decompress(buf, max_length=1 << 20)
            out += chunk
            _limit_or_fail(len(out), limit)
            if dec.eof:
                break
            if dec.needs_input:
                if not buf:
                    raise FsecError(E_DECOMP, "xz stream truncated")
                buf = buf[len(buf):]  # consumed everything
            else:
                buf = b""  # output-limited; drain with empty input
            if not chunk and dec.needs_input and not buf:
                raise FsecError(E_DECOMP, "xz stream truncated")
            stalled = stalled + 1 if not chunk else 0
            if stalled > 4:
                raise FsecError(E_DECOMP, "xz decompressor stalled")
    except lzma.LZMAError as exc:
        raise FsecError(E_DECOMP, f"xz: {exc}") from exc

    # SPEC §5: no stream padding / nothing after the single stream.
    if getattr(dec, "unused_data", b""):
        raise FsecError(E_DECOMP,
                        f"xz trailing bytes: {len(dec.unused_data)}")
    return bytes(out)


def _decompress_gzip(data: bytes, limit: int) -> bytes:
    """SPEC §5 comp=3: one gzip member, exact 10-byte header, nothing after.

    The 10-byte header is validated byte-for-byte here, so the deflate body is
    inflated raw (-15).  Using wbits=31 would let zlib accept non-conforming
    headers (OS byte, FNAME, ...), which §5 forbids.

    SPEC v1.1 §5: the decoder MUST compare these 10 bytes byte-for-byte -- a
    tolerant wbits=31 parse would accept a wrong OS/XFL/mtime, FNAME, etc. --
    and any mismatch is E_DECOMP (v1.0 G2).
    """
    if len(data) < 10:
        raise FsecError(E_DECOMP, "gzip: shorter than header")
    if data[:10] != GZIP_HEADER:
        raise FsecError(E_DECOMP, f"gzip header {data[:10].hex()}")

    d = zlib.decompressobj(-15)
    out = bytearray()
    buf = data[10:]
    stalled = 0
    try:
        while not d.eof:
            if not buf:
                raise FsecError(E_DECOMP, "gzip member not terminated")
            chunk = d.decompress(buf, 1 << 20)
            out += chunk
            _limit_or_fail(len(out), limit)
            buf = d.unconsumed_tail
            stalled = stalled + 1 if not chunk else 0
            if stalled > 4:
                raise FsecError(E_DECOMP, "gzip decompressor stalled")
    except zlib.error as exc:
        raise FsecError(E_DECOMP, f"gzip: {exc}") from exc

    rest = d.unused_data
    if len(rest) < 8:
        raise FsecError(E_DECOMP, "gzip: missing CRC/ISIZE trailer")
    if len(rest) > 8:
        raise FsecError(E_DECOMP, f"gzip: {len(rest) - 8} trailing bytes")

    crc, isize = struct.unpack("<II", rest)
    if crc != zlib.crc32(out) & 0xFFFFFFFF:
        raise FsecError(E_DECOMP, "gzip: CRC32 mismatch")
    if isize != len(out) & 0xFFFFFFFF:
        raise FsecError(E_DECOMP, "gzip: ISIZE mismatch")
    return bytes(out)


def decompress(comp: int, data: bytes, limit: int) -> bytes:
    """SPEC §5 dispatch.  Never called on unauthenticated bytes.

    SPEC v1.1 §6: at the decompression stage E_LIMIT outranks E_DECOMP -- once
    the limit is crossed the decoder fails immediately (v1.0 G17).
    """
    if comp == COMP_NONE:
        return _decompress_none(data, limit)
    if comp == COMP_ZSTD:
        return _decompress_zstd(data, limit)
    if comp == COMP_XZ:
        return _decompress_xz(data, limit)
    if comp == COMP_GZIP:
        return _decompress_gzip(data, limit)
    raise FsecError(E_COMP, f"comp={comp}")  # unreachable after header check


# ------------------------------------------------------------------ decode

def decode(blob: bytes, password: str, policy: Optional[Policy] = None) -> bytes:
    return decode_detailed(blob, password, policy)[0]


def decode_detailed(blob: bytes, password: str,
                    policy: Optional[Policy] = None):
    """Return (plaintext, Header).

    Pipeline: header (all validation) -> policy -> KDF -> AES-GCM -> inflate.
    """
    policy = policy or Policy()
    if len(blob) < HEADER_LEN:
        raise FsecError(E_TRUNC_HEADER, f"{len(blob)} < {HEADER_LEN}")

    h = parse_header(blob[:HEADER_LEN])
    # SPEC v1.1 §4: an unencodable password must be reported immediately as
    # E_PARAMS.  Header errors still win (they come first in §6), but this is
    # checked before policy so E_LIMIT cannot mask it.
    _encode_password(password)
    # SPEC v1.1 §2: ct length 0 is explicitly legal (comp=0 then yields an
    # empty plaintext; a compressed payload of 0 bytes normally fails as
    # E_DECOMP).  v1.0 G9.
    ct = blob[HEADER_LEN:]

    check_policy(h, len(ct), policy)          # §7: before any KDF work
    key = derive_key(password, h)             # §3
    compressed = aes_gcm_decrypt(key, h.nonce, ct, h.tag, h.aad)  # §4
    return decompress(h.comp, compressed, policy.max_output), h


# ------------------------------------------------------------------ encode
# Needed only to recompute the §8 vectors; not part of the decode contract.

def compress(comp: int, pt: bytes) -> bytes:
    # SPEC-GAP G19 (residual, non-blocking): §8 still says every implementation
    # MUST reproduce an identical ct_sha256, while §8's toolchain note and
    # §9/G19 say cross-library only *decodability* is required.  On one
    # toolchain both hold; across zstd/zlib versions the ct hash can differ.
    # If a ct_sha256 mismatches while header/aad/plaintext all match, suspect
    # the compressor version, not the decoder.
    if comp == COMP_NONE:
        return pt
    if comp == COMP_ZSTD:
        import zstandard as zstd
        try:
            c = zstd.ZstdCompressor(level=3, write_checksum=False,
                                    write_content_size=True, write_dict_id=False,
                                    threads=0)
        except TypeError:  # older/newer python-zstandard without `threads`
            c = zstd.ZstdCompressor(level=3, write_checksum=False,
                                    write_content_size=True, write_dict_id=False)
        return c.compress(pt)
    if comp == COMP_XZ:
        return lzma.compress(pt, format=lzma.FORMAT_XZ,
                             check=lzma.CHECK_CRC64, preset=6)
    if comp == COMP_GZIP:
        co = zlib.compressobj(6, zlib.DEFLATED, -15)
        body = co.compress(pt) + co.flush()
        trailer = struct.pack("<II", zlib.crc32(pt) & 0xFFFFFFFF,
                              len(pt) & 0xFFFFFFFF)
        return GZIP_HEADER + body + trailer
    raise ValueError(f"bad comp {comp}")


def build_header(comp: int, mem_kib: int, time: int, lanes: int,
                 threads: int, salt: bytes, nonce: bytes, tag: bytes) -> bytes:
    return Header(comp=comp, kdf=1, mem_kib=mem_kib, time=time, lanes=lanes,
                  threads=threads, tag_len=32, argon2_ver=0x13,
                  argon2_type=0x02, salt=salt, nonce=nonce, tag=tag).to_bytes()


def encode(plaintext: bytes, password: str, comp: int, mem_kib: int, time: int,
           lanes: int, threads: int, salt: bytes, nonce: bytes) -> bytes:
    """Full file: header || ct.  Encryption is not byte-stable per SPEC §0,
    but with fixed salt/nonce/params it is deterministic for these vectors."""
    payload = compress(comp, plaintext)
    # Two-pass: AAD depends on the header, which contains the GCM tag, which
    # depends on the AAD.  SPEC §3 defines AAD as header[0:68], i.e. the tag
    # bytes are NOT in the AAD, so a zero placeholder tag is enough.
    hdr = build_header(comp, mem_kib, time, lanes, threads,
                       salt, nonce, b"\x00" * TAG_LEN)
    key = derive_key(password, parse_header(hdr))
    ct, tag = aes_gcm_encrypt(key, nonce, payload, hdr[:AAD_LEN])
    return build_header(comp, mem_kib, time, lanes, threads, salt, nonce,
                        tag) + ct


# --------------------------------------------------------------------- CLI

def main(argv=None) -> int:
    import sys
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 2:
        print("usage: python3 fsec_indep.py <file> <password>", file=sys.stderr)
        return 2
    path, password = argv
    with open(path, "rb") as fh:
        blob = fh.read()
    try:
        pt = decode(blob, password)
    except FsecError as exc:
        print(exc.code)
        if exc.detail:
            print(exc.detail, file=sys.stderr)
        return 1
    sys.stdout.buffer.write(pt)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
