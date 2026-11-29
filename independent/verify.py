#!/usr/bin/env python3
"""Verify the independent FSEC-1 implementation against ../vectors.json.

    python3 independent/verify.py

Zero external path dependencies: SPEC.md and vectors.json are located
relative to this file (`../SPEC.md`, `../vectors.json`).

Checks per vector (SPEC §8):
  * rebuild the 84-byte header from password/salt/nonce/params and compare it
    byte-for-byte with `header_hex`
  * compare sha256(header[0:68]) with the given `aad_sha256`
  * re-compress the given plaintext with the normative §5 settings, then
    AES-256-GCM-encrypt it (AAD = header[0:68], nonce from the vector) and
    compare `tag_hex` / `ct_len` / `ct_sha256`
  * concatenate header||ct and compare `file_sha256`
  * run the independent decoder on the reconstructed file and compare the
    decoded plaintext with `plaintext_hash` / length

Vectors without `plaintext_hex` cannot be recomputed at all (no plaintext, no
ct bytes in the file) -- they are reported PARTIAL and listed in `skipped`.
The current vectors.json has plaintext_hex for all 8 vectors, so this is only
a defensive path.

The last stdout line is a JSON summary:
  {"vectors_pass":n,"vectors_total":n,"error_pass":n,"error_total":n,
   "failures":[...]}
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

try:
    import fsec_indep as F
except Exception as exc:  # pragma: no cover - environment problem
    print(f"FATAL: cannot import fsec_indep: {exc}", file=sys.stderr)
    raise SystemExit(2)

VECTORS_PATH = HERE.parent / "vectors.json"
SPEC_PATH = HERE.parent / "SPEC.md"

HEADER_LEN = F.HEADER_LEN
AAD_LEN = F.AAD_LEN

_FIELDS = [
    (0, 4, "magic"), (4, 5, "ver"), (5, 6, "flags"), (6, 7, "comp"),
    (7, 8, "kdf"), (8, 12, "mem_kib"), (12, 16, "time"), (16, 17, "lanes"),
    (17, 18, "threads"), (18, 19, "tag_len"), (19, 20, "argon2_ver"),
    (20, 21, "argon2_type"), (21, 24, "reserved"), (24, 56, "salt"),
    (56, 68, "nonce"), (68, 84, "tag"),
]


def field_name(offset: int) -> str:
    for start, end, name in _FIELDS:
        if start <= offset < end:
            return f"{name}@{start}"
    return f"byte@{offset}"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hex16(value) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()[:16]
    return str(value)[:16]


def first_diff(a: bytes, b: bytes):
    for i in range(min(len(a), len(b))):
        if a[i] != b[i]:
            return i
    if len(a) != len(b):
        return min(len(a), len(b))
    return None


class Report:
    def __init__(self) -> None:
        self.failures = []
        self.skipped = []

    def fail(self, vector, field, expected, actual, note=""):
        self.failures.append({
            "vector": vector,
            "field": field,
            "expected": hex16(expected),
            "actual": hex16(actual),
            "note": note,
        })
        extra = f"  ({note})" if note else ""
        print(f"    ! {field}: expected={hex16(expected)} "
              f"actual={hex16(actual)}{extra}")


def check_vector(v, rep: Report) -> bool:
    name = v["name"]
    print(f"[..] {name}")
    before = len(rep.failures)

    comp = v["comp"]
    p = v["params"]
    salt = bytes.fromhex(v["salt_hex"])
    nonce = bytes.fromhex(v["nonce_hex"])
    tag = bytes.fromhex(v["tag_hex"])

    # ---- 1. header reconstruction (SPEC §2) --------------------------------
    header = F.build_header(comp, p["mem_kib"], p["time"], p["lanes"],
                            p["threads"], salt, nonce, tag)
    given = bytes.fromhex(v["header_hex"])
    if len(given) != HEADER_LEN:
        # SPEC-GAP G15: the spec never says whether `header_hex` is the 84-byte
        # fixed part (incl. tag) or only the 68 AAD bytes; §1's layout implies
        # 84, and this check pins that assumption down.
        rep.fail(name, "header_hex.length", HEADER_LEN, len(given),
                 "§1 implies 84 bytes incl. tag")
    else:
        off = first_diff(header, given)
        if off is not None:
            rep.fail(name, field_name(off), header[off:off + 16],
                     given[off:off + 16],
                     f"first differing byte at offset {off}")

    # ---- 2. AAD hash (SPEC §3: AAD = header[0:68]) ------------------------
    aad_digest = sha256(header[:AAD_LEN])
    if aad_digest != v.get("aad_sha256"):
        rep.fail(name, "aad_sha256", v.get("aad_sha256"), aad_digest)

    # ---- 3. recompute ct / file / plaintext -------------------------------
    pt_hex = v.get("plaintext_hex")
    if pt_hex is None:
        # Defensive only: the current vectors.json ships plaintext_hex for all
        # 8 vectors.  Without it neither ct nor the file can be recomputed at
        # all (only hashes are given), so the vector would be PARTIAL by
        # necessity -- this is the old G14 situation, now fixed upstream.
        rep.skipped.append({
            "vector": name,
            "reason": "no plaintext_hex and no ct bytes: ct/file/decrypt "
                      "recomputation impossible from vectors.json alone",
        })
        ok = len(rep.failures) == before
        print(f"[{'PASS' if ok else 'FAIL'}] {name}  PARTIAL "
              f"(header+AAD only; see skipped)")
        return ok

    pt = bytes.fromhex(pt_hex)
    if len(pt) != v.get("plaintext_len"):
        rep.fail(name, "plaintext_len", v.get("plaintext_len"), len(pt))
    if sha256(pt) != v.get("plaintext_sha256"):
        rep.fail(name, "plaintext_sha256", v.get("plaintext_sha256"), sha256(pt))

    # SPEC §4/§8: the vector's `ct` is the AES-256-GCM *ciphertext* of the
    # compressed plaintext, with AAD = header[0:68] -- not the compressed
    # bytes themselves.  So the whole file must be produced by the encoder and
    # then split; comparing compress(pt) to ct_sha256 would be a bug.
    try:
        blob = F.encode(pt, v["password"], comp, p["mem_kib"], p["time"],
                        p["lanes"], p["threads"], salt, nonce)
    except Exception as exc:
        rep.fail(name, "encode", "no exception", f"{type(exc).__name__}: {exc}")
        print(f"[FAIL] {name}")
        return False

    enc_header = blob[:HEADER_LEN]
    ct = blob[HEADER_LEN:]
    enc_tag = enc_header[68:84]

    if enc_tag.hex() != v.get("tag_hex"):
        rep.fail(name, "tag_hex", v.get("tag_hex"), enc_tag.hex())
    if len(ct) != v.get("ct_len"):
        rep.fail(name, "ct_len", v.get("ct_len"), len(ct))
    if sha256(ct) != v.get("ct_sha256"):
        rep.fail(name, "ct_sha256", v.get("ct_sha256"), sha256(ct))

    if sha256(blob) != v.get("file_sha256"):
        rep.fail(name, "file_sha256", v.get("file_sha256"), sha256(blob))

    # ---- 4. run the independent decoder -----------------------------------
    try:
        got, got_header = F.decode_detailed(blob, v["password"])
    except F.FsecError as exc:
        rep.fail(name, "decode", "plaintext", f"{exc.code}: {exc.detail}")
        print(f"[FAIL] {name}")
        return False
    except Exception as exc:
        rep.fail(name, "decode", "plaintext", f"{type(exc).__name__}: {exc}")
        print(f"[FAIL] {name}")
        return False

    if got != pt:
        rep.fail(name, "decode.plaintext_sha256", sha256(pt), sha256(got),
                 "decoded bytes differ from vector plaintext")
    if got_header.to_bytes() != header:
        off = first_diff(got_header.to_bytes(), header)
        rep.fail(name, f"decode.header[{field_name(off or 0)}]",
                 header, got_header.to_bytes())

    ok = len(rep.failures) == before
    print(f"[{'PASS' if ok else 'FAIL'}] {name}")
    return ok


_POLICY_FIELDS = set(F.Policy.__dataclass_fields__)


def policy_from_limits(limits):
    """Build a Policy from a case's optional `limits` override.

    SPEC-GAP G20 (residual): v1.1 §8 says `limits` overrides the policy caps
    but never defines its schema -- key names, units, and whether it is a
    partial override or a complete policy.  Assumption used here: partial
    override, keys named exactly like Policy fields, values in the §7 units
    (KiB / count / bytes).  Unknown keys are reported, not silently swallowed.
    """
    if not limits:
        return None
    kwargs, unknown = {}, []
    for key, value in limits.items():
        if key in _POLICY_FIELDS:
            kwargs[key] = int(value)
        else:
            unknown.append(key)
    if unknown:
        print(f"    ? unknown limits keys {unknown} (ignored)")
    return F.Policy(**kwargs)


def check_error_case(case, rep: Report) -> bool:
    name = case["name"]
    allowed = case["codes_allowed"]
    # SPEC v1.1 §8: every error_case carries its own `password`.
    password = case["password"]
    policy = policy_from_limits(case.get("limits"))
    blob = bytes.fromhex(case["blob_hex"])
    try:
        F.decode(blob, password, policy)
    except F.FsecError as exc:
        got = exc.code
        detail = exc.detail
    except Exception as exc:
        got = f"EXC:{type(exc).__name__}"
        detail = str(exc)
    else:
        got = "SUCCESS"
        detail = "decoder accepted a blob that must be rejected"

    ok = got in allowed
    mark = "PASS" if ok else "FAIL"
    lim = f"  limits={case['limits']}" if case.get("limits") else ""
    print(f"[{mark}] {name:30s} -> {got}{lim}"
          + ("" if ok else f"   expected one of {allowed}  ({detail})"))
    if not ok:
        rep.failures.append({
            "vector": name,
            "field": "error_code",
            "expected": "|".join(allowed),
            "actual": got,
            "note": detail,
        })
    return ok


def main() -> int:
    raw = VECTORS_PATH.read_bytes()
    vectors = json.loads(raw.decode("utf-8"))
    rep = Report()

    print(f"vectors : {VECTORS_PATH}")
    print(f"spec    : {SPEC_PATH}")
    print()

    # ---- integrity / constant cross-checks (informational) ----------------
    print("== cross-checks ==")
    info = []
    if SPEC_PATH.exists():
        spec_digest = sha256(SPEC_PATH.read_bytes())
        if spec_digest == vectors.get("spec_sha256"):
            print(f"[OK]   spec_sha256 matches SPEC.md ({spec_digest[:16]})")
        else:
            print(f"[WARN] spec_sha256 mismatch: vectors.json says "
                  f"{str(vectors.get('spec_sha256'))[:16]}, SPEC.md is "
                  f"{spec_digest[:16]}")
            info.append("spec_sha256 mismatch")
    else:
        print("[WARN] SPEC.md not found next to vectors.json")
        info.append("SPEC.md missing")
    if vectors.get("builtin_salt_hex") == F.BUILTIN_SALT.hex():
        print("[OK]   builtin_salt_hex matches SPEC §3 bytes(range(32))")
    else:
        print("[WARN] builtin_salt_hex does not match SPEC §3")
        info.append("builtin_salt_hex mismatch")
    if vectors.get("hkdf_info_prefix_hex") == F.HKDF_INFO_PREFIX.hex():
        print("[OK]   hkdf_info_prefix_hex matches SPEC §3 b'FSEC1/kdf'")
    else:
        print("[WARN] hkdf_info_prefix_hex does not match SPEC §3")
        info.append("hkdf_info_prefix mismatch")
    if vectors.get("gzip_header_hex") == F.GZIP_HEADER.hex():
        print("[OK]   gzip_header_hex matches SPEC §5")
    else:
        print("[WARN] gzip_header_hex does not match SPEC §5")
        info.append("gzip_header mismatch")
    print(f"[..]   spec_version={vectors.get('spec_version')!r}"
          f" toolchain={vectors.get('toolchain', {}).get('zstandard')}"
          f"/zstd")
    if vectors.get("header_len") != HEADER_LEN:
        print(f"[WARN] header_len={vectors.get('header_len')} but spec says "
              f"{HEADER_LEN}")
        info.append("header_len mismatch")
    if vectors.get("aad_len") != AAD_LEN:
        print(f"[WARN] aad_len={vectors.get('aad_len')} but spec says {AAD_LEN}")
        info.append("aad_len mismatch")
    print()

    # ---- vectors ---------------------------------------------------------
    print("== vectors ==")
    vpass = 0
    vs = vectors["vectors"]
    for v in vs:
        if check_vector(v, rep):
            vpass += 1
    print()

    # ---- error cases -----------------------------------------------------
    print("== error cases ==")
    # SPEC v1.1 §8: each case carries its own `password` and may carry
    # `limits` (policy override).  v1.0's shared-password assumption (G12) is
    # gone.
    epass = 0
    cases = vectors.get("error_cases", [])
    for case in cases:
        if check_error_case(case, rep):
            epass += 1
    print()

    if rep.skipped:
        print("== skipped (vector is incomplete, not an impl failure) ==")
        for s in rep.skipped:
            print(f"[SKIP] {s['vector']}: {s['reason']}")
        print()

    print(f"vectors {vpass}/{len(vs)}   error cases {epass}/{len(cases)}"
          f"   failures {len(rep.failures)}")
    if info:
        print(f"info: {info}")

    summary = {
        "vectors_pass": vpass,
        "vectors_total": len(vs),
        "error_pass": epass,
        "error_total": len(cases),
        "failures": rep.failures,
        # extra keys (not required by the caller, useful for the report)
        "skipped": [s["vector"] for s in rep.skipped],
        "info": info,
    }
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if (vpass == len(vs) and epass == len(cases)
                 and not rep.failures) else 1


if __name__ == "__main__":
    raise SystemExit(main())
