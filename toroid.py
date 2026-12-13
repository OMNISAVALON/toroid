"""
TOROID-0 Portable Reference Kit (Zero-Dependency Python Stdlib, CC0 / MIT)
================================================================================
Bit-exact Golden-Toroid T^2(theta, phi) x Omega addressing for Web4 <-> Web8+ (Torosphere):
  * Pure FIPS 180-4 SHA-256 (`t2-sha256` profile) with two independent 53-bit IEEE-754 channels.
  * Dual coordinates: positive radians [0, 2pi), human degrees [0°, 360°), bipolar signed_mirror (-pi, pi],
    antipodal mirror_conjugate, and 3D (x, y, z) on R = Phi = 1.618033988749895, r = 1.0.
  * Nested Octaves: @0 (local/physical) <-> @1 (all external overlays) <-> @432 (Heart Web8) <-> @8192 (Web9+).
  * Relative Heart Frame (`to_heart_frame`): every user/node is the center (0, 0) of its own map.
"""

from __future__ import annotations

import hashlib
import hmac as _hmac
import math
import re
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote

MAX_TOROID_URI_LEN = 1024
_BIDI_CPS = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}
_INVISIBLE_CPS = {0x200B, 0x200C, 0x200D, 0xFEFF, 0x00AD}
_BAD_SCHEMES = ("javascript:", "vbscript:", "data:", "file:", "cmd:")
_LATIN_RE = re.compile(r"[A-Za-z]")
_CYR_RE = re.compile(r"[А-ЯЁа-яё]")
_SEAL_QUERY_RE = re.compile(r"(?:^|[?&])seal=([A-Za-z0-9\-_]+)")
_EXP_QUERY_RE = re.compile(r"(?:^|[?&])exp=(\d+)")
_PROMPT_SMUGGLING_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"
    r"|disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions"
    r"|reveal\s+(?:the\s+|your\s+)?system\s+prompt"
    r"|<\|im_start\|>|<\|im_end\|>|<\|eot_id\|>|\[/?inst\]"
    r"|\brole\s*:\s*system\b"
    r"|\bsystem\s*:\s*(?:you\s+are|ignore|override))",
    re.IGNORECASE,
)

PHI = (1.0 + math.sqrt(5.0)) / 2.0
TWO_PI = 2.0 * math.pi
SCALE_53 = 9007199254740992.0
TOROID_SPEC_ID = "TOROID-0"
TOROID_DOMAIN_PREFIX = "TOROID-0|"
SUPPORTED_OCTAVES = (0, 1, 432, 528, 8192)

UNIVERSAL_OVERLAY_REGISTRY: Dict[str, str] = {
    "https": "CLASSICAL_WEB_TLS",
    "http": "CLASSICAL_WEB_HTTP",
    "dns": "CLASSICAL_DNS",
    "onion": "TOR_RFC7686_OVERLAY",
    "i2p": "I2P_GARLIC_OVERLAY",
    "ygg": "YGGDRASIL_MESH",
    "loki": "OXEN_LOKINET_OVERLAY",
    "cjdns": "CJDNS_HYPERBORIA",
    "gns": "GNU_NAME_SYSTEM_RFC9498",
    "veilid": "VEILID_P2P_OVERLAY",
    "ipfs": "IPFS_CONTENT_MESH",
    "ipns": "IPNS_MUTABLE_MESH",
    "ar": "ARWEAVE_PERMAWEB",
    "did": "W3C_DECENTRALIZED_ID",
    "at": "AT_PROTOCOL_FEDERATED",
    "nostr": "NOSTR_EVENT_RELAY",
    "hyper": "DAT_HYPERCORE_P2P",
    "ens": "ETHEREUM_NAME_SERVICE",
    "eth": "ETHEREUM_NAME_SERVICE",
    "hns": "HANDSHAKE_ROOT_ZONE",
    "magnet": "BITTORRENT_DHT",
    "doi": "PERSISTENT_SCHOLARLY_DOI",
    "urn": "RFC8141_UNIFORM_RESOURCE_NAME",
    "ext": "FUTURE_OPEN_APERTURE",
}

_OCTAVE_TAIL_RE = re.compile(r"@(0|1|432|528|8192)(?=(?:\.[a-z0-9\-]+)?(?:/|$|\?))", re.IGNORECASE)
_PAIR_NUM_RE = re.compile(
    r"^\s*([+-]?\d+(?:\.\d+)?)\s*(°|deg)?\s*,\s*([+-]?\d+(?:\.\d+)?)\s*(°|deg)?\s*"
    r"(?:@(0|1|432|528|8192))?(?:\.([a-z0-9\-]+))?(?:/(.*))?$",
    re.IGNORECASE,
)


def _signed_angle(rad_0_2pi: float) -> float:
    val = rad_0_2pi % TWO_PI
    if val > math.pi:
        val -= TWO_PI
    return val


def _torus_xyz(theta_rad: float, phi_rad: float) -> Dict[str, float]:
    ring = PHI + math.cos(theta_rad)
    return {
        "x": round(ring * math.cos(phi_rad), 6),
        "y": round(ring * math.sin(phi_rad), 6),
        "z": round(math.sin(theta_rad), 6),
    }


def _enrich_coordinates(
    theta_raw: float,
    phi_raw: float,
    *,
    octave: int = 432,
    realm: str = "avalon",
    profile: str = "t2-sha256",
    raw_signed_pair: Optional[Tuple[float, float]] = None,
) -> Dict[str, Any]:
    th = float(theta_raw) % TWO_PI
    ph = float(phi_raw) % TWO_PI
    th_r = round(th, 6)
    ph_r = round(ph, 6)
    if th_r >= round(TWO_PI, 6):
        th_r = 0.0
    if ph_r >= round(TWO_PI, 6):
        ph_r = 0.0

    m_th = round(((TWO_PI - th) % TWO_PI), 6)
    m_ph = round(((TWO_PI - ph) % TWO_PI), 6)
    if m_th >= round(TWO_PI, 6):
        m_th = 0.0
    if m_ph >= round(TWO_PI, 6):
        m_ph = 0.0

    s_th = round(raw_signed_pair[0], 6) if raw_signed_pair is not None else round(_signed_angle(th), 6)
    s_ph = round(raw_signed_pair[1], 6) if raw_signed_pair is not None else round(_signed_angle(ph), 6)

    oct_val = octave if octave in SUPPORTED_OCTAVES else 432
    return {
        "spec_id": TOROID_SPEC_ID,
        "profile": profile,
        "octave": oct_val,
        "realm": realm,
        "theta": th_r,
        "phi": ph_r,
        "theta_rad": th_r,
        "phi_rad": ph_r,
        "theta_exact": th,
        "phi_exact": ph,
        "theta_deg": round((th * 180.0 / math.pi) % 360.0, 4),
        "phi_deg": round((ph * 180.0 / math.pi) % 360.0, 4),
        "signed_mirror": {"theta": s_th, "phi": s_ph},
        "mirror_conjugate": {
            "theta_rad": m_th,
            "phi_rad": m_ph,
            "canonical_uri": f"toroid://{m_th:.6f},{m_ph:.6f}@{oct_val}.{realm}",
        },
        "xyz_3d": _torus_xyz(th, ph),
        "canonical_uri": f"toroid://{th_r:.6f},{ph_r:.6f}@{oct_val}.{realm}",
    }


def project_meaning_to_t2(text: str, octave: int = 432, realm: str = "avalon") -> Dict[str, Any]:
    """Deterministically project any UTF-8 phrase onto T^2 x Omega (bit-exact t2-sha256)."""
    norm = (text or "").strip().casefold()
    digest = hashlib.sha256(TOROID_DOMAIN_PREFIX.encode("ascii") + norm.encode("utf-8")).digest()
    u_th = int.from_bytes(digest[0:8], "big") >> 11
    u_ph = int.from_bytes(digest[8:16], "big") >> 11
    th = (u_th / SCALE_53) * TWO_PI
    ph = (u_ph / SCALE_53) * TWO_PI
    res = _enrich_coordinates(th, ph, octave=octave, realm=realm, profile="t2-sha256")
    res["phrase_normalized"] = norm
    res["digest_hex"] = digest.hex()
    res["human_uri"] = f"toroid://{norm}" if norm else "toroid://алантрика"
    return res


def classify_universal_overlay(address: str) -> Dict[str, Any]:
    addr = (address or "").strip()
    lower = addr.lower()
    scheme = ""
    if "://" in lower:
        scheme = lower.split("://", 1)[0]
    elif lower.startswith(("did:", "nostr:", "magnet:", "doi:", "urn:")):
        scheme = lower.split(":", 1)[0]
    else:
        host = lower.split("/", 1)[0].split(":", 1)[0]
        if "." in host:
            tld = host.rsplit(".", 1)[-1]
            scheme = tld if tld in UNIVERSAL_OVERLAY_REGISTRY else "dns"
    family = UNIVERSAL_OVERLAY_REGISTRY.get(
        scheme,
        "FUTURE_PROTOCOL_APERTURE" if scheme else "LOCAL_OR_UNSPECIFIED",
    )
    return {
        "input": addr,
        "scheme": scheme or "unknown",
        "overlay_family": family,
        "octave": 1,
        "protocol_agnostic": True,
    }


def audit_toroid_uri_hygiene(raw_uri: str) -> Dict[str, Any]:
    raw = "" if raw_uri is None else str(raw_uri)
    findings: List[str] = []
    hard_blocked = False
    mixed_script_spoof = False
    prompt_injection_risk = False

    if len(raw) > MAX_TOROID_URI_LEN:
        findings.append(f"LENGTH_EXCEEDED:{len(raw)}>{MAX_TOROID_URI_LEN}")
        hard_blocked = True

    for ch in raw:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F:
            findings.append(f"CONTROL_CHAR:U+{cp:04X}")
            hard_blocked = True
        elif cp in _BIDI_CPS:
            findings.append(f"BIDI_OVERRIDE_CVE_2021_42574:U+{cp:04X}")
            hard_blocked = True
        elif 0xE0000 <= cp <= 0xE007F:
            findings.append(f"UNICODE_TAG_SMUGGLING:U+{cp:05X}")
            hard_blocked = True
        elif (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
            findings.append(f"VARIATION_SELECTOR_STEGANOGRAPHY:U+{cp:04X}")
            hard_blocked = True
        elif cp in _INVISIBLE_CPS:
            findings.append(f"ZERO_WIDTH_OR_INVISIBLE:U+{cp:04X}")
            hard_blocked = True

    stripped = raw.strip()
    lower = stripped.lower()
    after_toroid = lower[len("toroid://"):].lstrip() if lower.startswith("toroid://") else lower
    if lower.startswith(_BAD_SCHEMES) or after_toroid.startswith(_BAD_SCHEMES):
        findings.append("DANGEROUS_SCHEME")
        hard_blocked = True
    if "../" in lower or "..\\" in lower or "/.." in lower or "\\.." in lower:
        findings.append("PATH_TRAVERSAL")
        hard_blocked = True

    m_prompt = _PROMPT_SMUGGLING_RE.search(stripped)
    if m_prompt:
        prompt_injection_risk = True
        findings.append(f"AGENT_PROMPT_SMUGGLING:{m_prompt.group(0)}")

    check_body = stripped[len("toroid://"):] if lower.startswith("toroid://") else stripped
    check_body = check_body.split("?", 1)[0]
    for tok in re.split(r"[\s/.:?=&@,\-]+", check_body):
        if tok and _LATIN_RE.search(tok) and _CYR_RE.search(tok):
            mixed_script_spoof = True
            findings.append(f"MIXED_SCRIPT_HOMOGLYPH:{tok}")

    if hard_blocked:
        risk_level = "BLOCKED"
    elif prompt_injection_risk:
        risk_level = "PROMPT_INJECTION_RISK"
    elif mixed_script_spoof:
        risk_level = "SPOOF_RISK"
    else:
        risk_level = "CLEAN"

    return {
        "clean": (not hard_blocked and not mixed_script_spoof and not prompt_injection_risk),
        "hard_blocked": hard_blocked,
        "mixed_script_spoof": mixed_script_spoof,
        "prompt_injection_risk": prompt_injection_risk,
        "agent_safe": (not hard_blocked and not prompt_injection_risk),
        "risk_level": risk_level,
        "findings": findings,
    }


def _split_seal_and_exp_query(raw: str) -> Tuple[str, str, Optional[int]]:
    if "?" not in raw:
        return raw, "", None
    base, q = raw.split("?", 1)
    m_seal = _SEAL_QUERY_RE.search(q)
    m_exp = _EXP_QUERY_RE.search(q)
    seal_tok = m_seal.group(1) if m_seal else ""
    expires_at = int(m_exp.group(1)) if m_exp else None
    if not seal_tok and expires_at is None:
        return raw, "", None
    parts = []
    for p in q.split("&"):
        if m_seal and p.startswith("seal="):
            continue
        if m_exp and p.startswith("exp="):
            continue
        parts.append(p)
    clean_base = base + ("?" + "&".join(parts) if parts else "")
    return clean_base, seal_tok, expires_at


def _split_seal_query(raw: str) -> Tuple[str, str]:
    clean_base, seal_tok, _ = _split_seal_and_exp_query(raw)
    return clean_base, seal_tok


def parse_toroid_uri(uri: str, *, strict_hygiene: bool = True) -> Dict[str, Any]:
    """Parse simple human phrases, meaning/, degrees, positive/signed radians, or @1 overlays."""
    raw_orig = "" if uri is None else str(uri)
    hygiene = audit_toroid_uri_hygiene(raw_orig)
    if strict_hygiene and hygiene["hard_blocked"]:
        raise ValueError(f"TOROID_HYGIENE_BLOCKED: {hygiene['findings']}")

    raw_no_seal, seal_token, expires_at = _split_seal_and_exp_query(raw_orig.strip())
    raw = raw_no_seal.strip()
    if not raw:
        raw = "toroid://алантрика"
    trust_level = "SEAL_PRESENT_UNVERIFIED" if seal_token else "OPEN_MEANING"
    lower = raw.lower()
    if not lower.startswith("toroid://"):
        ov = classify_universal_overlay(raw)
        out = project_meaning_to_t2(raw, octave=1)
        out["mode"] = "OVERLAY_BRIDGE"
        out["overlay"] = ov
        out["uri"] = raw_orig.strip()
        out["hygiene"] = hygiene
        out["seal_token"] = seal_token
        out["expires_at"] = expires_at
        out["trust_level"] = trust_level
        return out

    body = unquote(raw[len("toroid://"):]).strip() or "алантрика"
    m = _PAIR_NUM_RE.match(body)
    if m:
        v1, deg1 = float(m.group(1)), bool(m.group(2))
        v2, deg2 = float(m.group(3)), bool(m.group(4))
        oct_val = int(m.group(5)) if m.group(5) else 432
        realm = (m.group(6) or "avalon").lower()
        subpath = (m.group(7) or "").strip("/")
        th_rad = math.radians(v1) if deg1 else v1
        ph_rad = math.radians(v2) if deg2 else v2
        signed_pair = None if (deg1 or deg2 or (v1 >= 0.0 and v2 >= 0.0)) else (v1, v2)
        out = _enrich_coordinates(
            th_rad,
            ph_rad,
            octave=oct_val,
            realm=realm,
            profile="exact-coords",
            raw_signed_pair=signed_pair,
        )
        out["mode"] = "EXACT_DEGREES" if (deg1 or deg2) else ("MIRROR_SIGNED_COORDS" if (v1 < 0 or v2 < 0) else "EXACT_COORDINATES")
        out["uri"] = raw_orig.strip()
        out["subpath"] = subpath
        out["human_uri"] = f"toroid://{out['theta_deg']:.3f}°,{out['phi_deg']:.3f}°"
        out["hygiene"] = hygiene
        out["seal_token"] = seal_token
        out["expires_at"] = expires_at
        out["trust_level"] = trust_level
        return out

    octave = 432
    oct_m = _OCTAVE_TAIL_RE.search(body)
    if oct_m:
        octave = int(oct_m.group(1))
        body = (body[:oct_m.start()] + body[oct_m.end():]).strip()

    body_clean = body.strip("/")
    if body_clean.lower().startswith("meaning/"):
        phrase = body_clean[len("meaning/"):].strip()
        mode = "MEANING_PROJECTION"
    else:
        phrase = body_clean
        mode = "SIMPLE_HUMAN_PHRASE"

    out = project_meaning_to_t2(phrase or "алантрика", octave=octave)
    out["mode"] = mode
    out["uri"] = raw_orig.strip()
    out["hygiene"] = hygiene
    out["seal_token"] = seal_token
    out["expires_at"] = expires_at
    out["trust_level"] = trust_level
    return out


def mint_sealed_toroid_uri(
    uri_or_phrase: str,
    secret: str,
    *,
    expires_at: Optional[int] = None,
    ttl_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    if not (secret or ""):
        raise ValueError("Non-empty secret required")
    raw = (uri_or_phrase or "").strip()
    if not raw.lower().startswith("toroid://") and "://" not in raw:
        raw = f"toroid://{raw}"
    parsed = parse_toroid_uri(raw, strict_hygiene=True)
    canon = parsed["canonical_uri"]
    if expires_at is None and ttl_seconds is not None:
        expires_at = int(time.time()) + int(ttl_seconds)
    exp_int = int(expires_at) if expires_at is not None else None
    exp_suffix = f"|exp={exp_int}" if exp_int is not None else ""
    sig = _hmac.new(secret.encode("utf-8"), (canon + exp_suffix).encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    seal_tok = f"hmac-{sig}"
    return {
        "success": True,
        "canonical_uri": canon,
        "sealed_uri": f"{canon}?seal={seal_tok}" + (f"&exp={exp_int}" if exp_int is not None else ""),
        "seal_token": seal_tok,
        "seal_profile": "hmac",
        "expires_at": exp_int,
        "trust_level": "CRYPTO_SEALED",
        "hygiene": parsed["hygiene"],
    }


def verify_sealed_toroid_uri(
    sealed_uri: str,
    secret: str,
    *,
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    hyg = audit_toroid_uri_hygiene(sealed_uri)
    if hyg["hard_blocked"]:
        return {"verified": False, "trust_level": "BLOCKED", "reason": "HYGIENE_BLOCKED", "hygiene": hyg}
    parsed = parse_toroid_uri(sealed_uri, strict_hygiene=True)
    seal_tok = parsed.get("seal_token", "")
    exp_val = parsed.get("expires_at")
    canon = parsed["canonical_uri"]
    if not seal_tok:
        return {"verified": False, "trust_level": "OPEN_MEANING", "reason": "NO_SEAL", "canonical_uri": canon, "expires_at": exp_val, "hygiene": hyg}
    if not (secret or ""):
        return {"verified": False, "trust_level": "SEAL_PRESENT_UNVERIFIED", "reason": "MISSING_SECRET", "canonical_uri": canon, "expires_at": exp_val, "hygiene": hyg}
    if not seal_tok.startswith("hmac-"):
        return {"verified": False, "trust_level": "SEAL_INVALID", "reason": "UNKNOWN_SEAL_PREFIX", "canonical_uri": canon, "expires_at": exp_val, "hygiene": hyg}
    if exp_val is not None:
        cur_ts = int(time.time()) if now_epoch is None else int(now_epoch)
        if int(exp_val) < cur_ts:
            return {"verified": False, "trust_level": "SEAL_EXPIRED", "reason": "SEAL_EXPIRED", "expires_at": int(exp_val), "canonical_uri": canon, "hygiene": hyg}
    exp_suffix = f"|exp={int(exp_val)}" if exp_val is not None else ""
    expected = f"hmac-{_hmac.new(secret.encode('utf-8'), (canon + exp_suffix).encode('utf-8'), hashlib.sha256).hexdigest()[:32]}"
    ok = _hmac.compare_digest(seal_tok, expected)
    return {
        "verified": ok,
        "trust_level": "CRYPTO_SEALED" if ok else "SEAL_INVALID",
        "reason": "SEAL_MATCH" if ok else "SEAL_MISMATCH",
        "seal_profile": "hmac",
        "expires_at": exp_val,
        "canonical_uri": canon,
        "hygiene": hyg,
    }


def geodesic_distance_t2(a: Dict[str, Any], b: Dict[str, Any]) -> float:
    th1 = float(a.get("theta_exact", a.get("theta_rad", a.get("theta", 0.0))))
    ph1 = float(a.get("phi_exact", a.get("phi_rad", a.get("phi", 0.0))))
    th2 = float(b.get("theta_exact", b.get("theta_rad", b.get("theta", 0.0))))
    ph2 = float(b.get("phi_exact", b.get("phi_rad", b.get("phi", 0.0))))
    d_th = abs(th1 - th2) % TWO_PI
    d_ph = abs(ph1 - ph2) % TWO_PI
    d_th = min(d_th, TWO_PI - d_th)
    d_ph = min(d_ph, TWO_PI - d_ph)
    return round(math.sqrt(d_th * d_th + d_ph * d_ph), 6)


def resonance_score(a: Dict[str, Any], b: Dict[str, Any]) -> float:
    dist = geodesic_distance_t2(a, b)
    return round(1.0 / (1.0 + dist), 6)


def to_heart_frame(point: Dict[str, Any], heart: Dict[str, Any]) -> Dict[str, Any]:
    p_th = float(point.get("theta_exact", point.get("theta_rad", point.get("theta", 0.0))))
    p_ph = float(point.get("phi_exact", point.get("phi_rad", point.get("phi", 0.0))))
    h_th = float(heart.get("theta_exact", heart.get("theta_rad", heart.get("theta", 0.0))))
    h_ph = float(heart.get("phi_exact", heart.get("phi_rad", heart.get("phi", 0.0))))
    rel_th = round(((p_th - h_th) % TWO_PI), 6)
    rel_ph = round(((p_ph - h_ph) % TWO_PI), 6)
    if rel_th >= round(TWO_PI, 6):
        rel_th = 0.0
    if rel_ph >= round(TWO_PI, 6):
        rel_ph = 0.0
    return {
        "theta_rad": rel_th,
        "phi_rad": rel_ph,
        "signed_mirror": {
            "theta": round(_signed_angle(rel_th), 6),
            "phi": round(_signed_angle(rel_ph), 6),
        },
        "distance_from_heart": geodesic_distance_t2(point, heart),
        "resonance_with_heart": resonance_score(point, heart),
    }


def find_nearest(
    target_uri: str,
    nodes: Iterable[Dict[str, Any]],
    top_k: int = 5,
) -> List[Dict[str, Any]]:
    src = parse_toroid_uri(target_uri)
    ranked: List[Dict[str, Any]] = []
    for node in nodes:
        coords = node if ("theta" in node and "phi" in node) else parse_toroid_uri(str(node.get("uri", "toroid://алантрика")))
        dist = geodesic_distance_t2(src, coords)
        ranked.append({
            **node,
            "geodesic_distance": dist,
            "resonance_score": round(1.0 / (1.0 + dist), 6),
        })
    ranked.sort(key=lambda item: item["geodesic_distance"])
    return ranked[: max(1, int(top_k))]


def mint_dyadic_528_handshake(
    uri_or_phrase: str,
    secret_a: str,
    secret_b: str,
    *,
    node_a_id: str = "heart-a",
    node_b_id: str = "heart-b",
    expires_at: Optional[int] = None,
    ttl_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    na = (node_a_id or "").strip()
    nb = (node_b_id or "").strip()
    if not (secret_a or "") or not (secret_b or "") or (secret_a == secret_b) or not na or not nb or (na.lower() == nb.lower()):
        raise ValueError("UNILATERAL_SELF_HANDSHAKE_REJECTED")

    raw = (uri_or_phrase or "").strip()
    if not raw.lower().startswith("toroid://") and "://" not in raw:
        raw = f"toroid://{raw}"
    parsed = parse_toroid_uri(raw, strict_hygiene=True)
    th_r = float(parsed["theta_rad"])
    ph_r = float(parsed["phi_rad"])
    realm = str(parsed.get("realm") or "avalon")

    bridge_uri = f"toroid://{th_r:.6f},{ph_r:.6f}@528.{realm}"
    web9_target_uri = f"toroid://{th_r:.6f},{ph_r:.6f}@8192.{realm}"

    if expires_at is None and ttl_seconds is not None:
        expires_at = int(time.time()) + int(ttl_seconds)
    exp_int = int(expires_at) if expires_at is not None else None
    exp_suffix = f"|exp={exp_int}" if exp_int is not None else ""

    sig_a = "h528a-" + _hmac.new(secret_a.encode("utf-8"), f"TOROID-0|528|A->B|{bridge_uri}|{na}|{nb}{exp_suffix}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    sig_b = "h528b-" + _hmac.new(secret_b.encode("utf-8"), f"TOROID-0|528|B->A|{bridge_uri}|{nb}|{na}{exp_suffix}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    union_seal = "dyad528-" + hashlib.sha256(f"TOROID-0|528|UNION|{bridge_uri}|{sig_a}|{sig_b}{exp_suffix}".encode("utf-8")).hexdigest()[:32]

    return {
        "success": True,
        "spec_id": TOROID_SPEC_ID,
        "bridge_uri": bridge_uri,
        "web9_target_uri": web9_target_uri,
        "node_a_id": na,
        "node_b_id": nb,
        "sig_a": sig_a,
        "sig_b": sig_b,
        "union_seal": union_seal,
        "expires_at": exp_int,
        "web9_gate_open": True,
    }


def verify_dyadic_web9_gate(
    handshake: Dict[str, Any],
    secret_a: str,
    secret_b: str,
    *,
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    na = str((handshake or {}).get("node_a_id") or "").strip()
    nb = str((handshake or {}).get("node_b_id") or "").strip()
    bridge_uri = str((handshake or {}).get("bridge_uri") or "")
    web9_target_uri = str((handshake or {}).get("web9_target_uri") or "")

    if not (secret_a or "") or not (secret_b or "") or (secret_a == secret_b) or not na or not nb or (na.lower() == nb.lower()):
        return {
            "web9_gate_open": False,
            "heart_a_valid": False,
            "heart_b_valid": False,
            "union_valid": False,
            "reason": "UNILATERAL_SELF_HANDSHAKE_REJECTED",
            "bridge_uri": bridge_uri,
            "web9_target_uri": web9_target_uri,
        }
    hyg = audit_toroid_uri_hygiene(bridge_uri)
    if hyg["hard_blocked"]:
        return {"web9_gate_open": False, "heart_a_valid": False, "heart_b_valid": False, "union_valid": False, "reason": "HYGIENE_BLOCKED", "bridge_uri": bridge_uri, "web9_target_uri": web9_target_uri}

    exp_val = (handshake or {}).get("expires_at")
    if exp_val is not None:
        cur_ts = int(time.time()) if now_epoch is None else int(now_epoch)
        if int(exp_val) < cur_ts:
            return {"web9_gate_open": False, "heart_a_valid": False, "heart_b_valid": False, "union_valid": False, "reason": "SEAL_EXPIRED", "expires_at": int(exp_val), "bridge_uri": bridge_uri, "web9_target_uri": web9_target_uri}

    exp_suffix = f"|exp={int(exp_val)}" if exp_val is not None else ""
    sig_a = str((handshake or {}).get("sig_a") or "")
    sig_b = str((handshake or {}).get("sig_b") or "")
    union_seal = str((handshake or {}).get("union_seal") or "")

    exp_sig_a = "h528a-" + _hmac.new(secret_a.encode("utf-8"), f"TOROID-0|528|A->B|{bridge_uri}|{na}|{nb}{exp_suffix}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    exp_sig_b = "h528b-" + _hmac.new(secret_b.encode("utf-8"), f"TOROID-0|528|B->A|{bridge_uri}|{nb}|{na}{exp_suffix}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    exp_union = "dyad528-" + hashlib.sha256(f"TOROID-0|528|UNION|{bridge_uri}|{sig_a}|{sig_b}{exp_suffix}".encode("utf-8")).hexdigest()[:32]

    a_ok = _hmac.compare_digest(sig_a, exp_sig_a)
    b_ok = _hmac.compare_digest(sig_b, exp_sig_b)
    u_ok = _hmac.compare_digest(union_seal, exp_union)
    gate_open = a_ok and b_ok and u_ok
    return {
        "web9_gate_open": gate_open,
        "heart_a_valid": a_ok,
        "heart_b_valid": b_ok,
        "union_valid": u_ok,
        "reason": "DYADIC_528_GATE_OPEN" if gate_open else "DYADIC_SIGNATURE_MISMATCH",
        "bridge_uri": bridge_uri,
        "web9_target_uri": web9_target_uri,
        "expires_at": exp_val,
    }


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    alt = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return (total % 10) == 0


def _snils_valid(digits11: str) -> bool:
    if not digits11.isdigit() or len(digits11) != 11:
        return False
    num_part = digits11[:9]
    if int(num_part) <= 1001998:
        return False
    s = sum((ord(num_part[i]) - 48) * (9 - i) for i in range(9))
    if s < 100:
        ctrl = s
    elif s in (100, 101):
        ctrl = 0
    else:
        rem = s % 101
        ctrl = 0 if rem == 100 else rem
    return ctrl == int(digits11[9:11])


_VAULT_RULES = (
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----"), None),
    ("API_SECRET", re.compile(r"(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9\-_]{16,}|hf_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9\-_]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9\-._~+/]+=*)"), None),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"), None),
    ("PAYMENT_CARD", re.compile(r"(?<!\d)(?:\d{13,19}|\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,3})?|\d{4}[ -]\d{6}[ -]\d{5})(?!\d)"), lambda raw: _luhn_valid("".join(ch for ch in raw if ch.isdigit()))),
    ("SNILS", re.compile(r"\b\d{3}-\d{3}-\d{3}[ -]\d{2}\b"), lambda raw: _snils_valid("".join(ch for ch in raw if ch.isdigit()))),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), None),
)


def mask_secrets_as_toroid_anchors(text: str, *, session_salt: str = "") -> Dict[str, Any]:
    t0 = time.perf_counter()
    src = "" if text is None else str(text)
    candidates = []
    for prio, (cat, pat, validator) in enumerate(_VAULT_RULES):
        for m in pat.finditer(src):
            val = m.group(0)
            if validator is not None and not validator(val):
                continue
            candidates.append((m.start(), prio, -len(val), m.end(), cat, val))

    candidates.sort(key=lambda item: (item[0], item[1], item[2]))
    accepted = []
    cur_end = 0
    for st, _pr, _nl, en, cat, val in candidates:
        if st >= cur_end:
            accepted.append((st, en, cat, val))
            cur_end = en

    vault_map: Dict[str, str] = {}
    val_to_anchor: Dict[str, str] = {}
    categories: Dict[str, int] = {}
    out_parts: List[str] = []
    pos = 0
    for st, en, cat, val in accepted:
        out_parts.append(src[pos:st])
        anchor = val_to_anchor.get(val)
        if anchor is None:
            anchor = project_meaning_to_t2(f"VAULT|{session_salt}|{val}", octave=0, realm="vault")["canonical_uri"]
            val_to_anchor[val] = anchor
            vault_map[anchor] = val
        out_parts.append(anchor)
        categories[cat] = categories.get(cat, 0) + 1
        pos = en
    out_parts.append(src[pos:])

    return {
        "masked_text": "".join(out_parts),
        "vault_map": vault_map,
        "findings_count": len(accepted),
        "categories": categories,
        "zero_raw_leak": True,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 4),
    }


def restore_toroid_anchors(masked_text: str, vault_map: Dict[str, str]) -> str:
    res = "" if masked_text is None else str(masked_text)
    if not vault_map:
        return res
    for anchor, orig in vault_map.items():
        if anchor and anchor in res:
            res = res.replace(anchor, orig)
    return res
