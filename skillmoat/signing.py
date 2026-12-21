"""Detached Ed25519 manifest signatures using only the Python standard library."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .manifest import manifest_digest

SIGNATURE_SCHEMA_VERSION = 1
SIGNATURE_ALGORITHM = "ed25519"

# Ed25519 parameters and base point from RFC 8032.
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960
_B = (_BX, _BY, 1, (_BX * _BY) % _P)
_IDENTITY = (0, 1, 1, 0)
_HEX = frozenset("0123456789abcdefABCDEF")


def _point_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _scalar_mult(k: int, point: tuple[int, int, int, int]):
    result = _IDENTITY
    addend = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _point_encode(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    inv = pow(z, _P - 2, _P)
    x = x * inv % _P
    y = y * inv % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _xrecover(y: int, sign: int) -> int | None:
    y2 = y * y % _P
    xx = (y2 - 1) * pow(_D * y2 + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = x * _I % _P
    if (x * x - xx) % _P != 0:
        return None
    if x == 0 and sign:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _point_decode(data: bytes) -> tuple[int, int, int, int]:
    if len(data) != 32:
        raise ValueError("invalid point")
    value = int.from_bytes(data, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("invalid point")
    x = _xrecover(y, sign)
    if x is None:
        raise ValueError("invalid point")
    return (x, y, 1, x * y % _P)


def _point_equal(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p
    x2, y2, z2, _ = q
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def _clamp(scalar_bytes: bytes) -> int:
    a = int.from_bytes(scalar_bytes, "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def _parse_hex(text: str, size: int, label: str, allow_whitespace: bool) -> bytes:
    if not isinstance(text, str):
        raise ValueError(f"{label} must be {size * 2} hex characters")
    cleaned = "".join(text.split()) if allow_whitespace else text
    if len(cleaned) != size * 2 or any(ch not in _HEX for ch in cleaned):
        raise ValueError(f"{label} must be {size * 2} hex characters")
    return bytes.fromhex(cleaned)


def parse_seed(text: str) -> bytes:
    return _parse_hex(text, 32, "private key", allow_whitespace=True)


def parse_public_key(text: str) -> bytes:
    return _parse_hex(text, 32, "public key", allow_whitespace=True)


def public_key_from_seed(seed: bytes) -> bytes:
    digest = hashlib.sha512(seed).digest()
    return _point_encode(_scalar_mult(_clamp(digest[:32]), _B))


def sign_message(seed: bytes, message: bytes) -> bytes:
    digest = hashlib.sha512(seed).digest()
    a = _clamp(digest[:32])
    prefix = digest[32:]
    public_key = _point_encode(_scalar_mult(a, _B))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_encoded = _point_encode(_scalar_mult(r, _B))
    k = int.from_bytes(
        hashlib.sha512(r_encoded + public_key + message).digest(), "little"
    ) % _L
    s = (r + k * a) % _L
    return r_encoded + s.to_bytes(32, "little")


def verify_message(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        a_point = _point_decode(public_key)
        r_point = _point_decode(signature[:32])
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(
        hashlib.sha512(signature[:32] + public_key + message).digest(), "little"
    ) % _L
    lhs = _scalar_mult(s, _B)
    rhs = _point_add(r_point, _scalar_mult(k, a_point))
    return _point_equal(lhs, rhs)


def sign_manifest(manifest: dict, seed_text: str) -> dict:
    seed = parse_seed(seed_text)
    digest = manifest_digest(manifest)
    return {
        "schema_version": SIGNATURE_SCHEMA_VERSION,
        "algorithm": SIGNATURE_ALGORITHM,
        "manifest_sha256": digest,
        "public_key": public_key_from_seed(seed).hex(),
        "signature": sign_message(seed, digest.encode("ascii")).hex(),
    }


def write_signature(manifest: dict, seed_text: str,
                    signature_path: Path | str) -> tuple[dict, Path]:
    artifact = sign_manifest(manifest, seed_text)
    path = Path(signature_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(artifact, indent=2, sort_keys=True) + "\n")
    return artifact, path


def _is_manifest_digest(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 71
        and value.startswith("sha256:")
        and all(ch in _HEX for ch in value[7:])
    )


def signature_status(manifest: dict, signature_path: Path | str,
                     public_key_path: Path | str | None = None) -> str | None:
    """Return a signature drift code, or None when the manifest is validly signed."""
    path = Path(signature_path)
    if not path.exists():
        return "signature_missing"
    try:
        artifact = json.loads(path.read_text())
    except (OSError, ValueError):
        return "signature_invalid"
    if not isinstance(artifact, dict):
        return "signature_invalid"
    version = artifact.get("schema_version")
    if isinstance(version, bool) or version != SIGNATURE_SCHEMA_VERSION:
        return "signature_invalid"
    if artifact.get("algorithm") != SIGNATURE_ALGORITHM:
        return "signature_invalid"
    digest = artifact.get("manifest_sha256")
    public_hex = artifact.get("public_key")
    signature_hex = artifact.get("signature")
    if not isinstance(digest, str) or not isinstance(public_hex, str) \
            or not isinstance(signature_hex, str):
        return "signature_invalid"
    if not _is_manifest_digest(digest):
        return "signature_invalid"
    try:
        public_key = _parse_hex(public_hex, 32, "public key", allow_whitespace=False)
        signature = _parse_hex(signature_hex, 64, "signature", allow_whitespace=False)
    except ValueError:
        return "signature_invalid"
    if not verify_message(public_key, digest.encode("ascii"), signature):
        return "signature_invalid"
    if public_key_path is not None:
        try:
            pinned = parse_public_key(Path(public_key_path).read_text())
        except (OSError, ValueError):
            return "signature_invalid"
        if pinned != public_key:
            return "signature_invalid"
    if manifest_digest(manifest) != digest:
        return "signature_mismatch"
    return None
