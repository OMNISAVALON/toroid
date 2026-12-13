/* TOROID-0 Portable Reference Kit (Zero-Dependency Browser/Node JS, CC0 / MIT)
 * Bit-exact FIPS 180-4 SHA-256 + 2 independent 53-bit IEEE-754 channels on T^2 x Omega.
 */
(() => {
  "use strict";
  const PHI = (1 + Math.sqrt(5)) / 2;
  const TWO_PI = Math.PI * 2;
  const SCALE_53 = 9007199254740992; // 2^53
  const TOROID_SPEC_ID = "TOROID-0";
  const TOROID_DOMAIN_PREFIX = "TOROID-0|";
  const OCTAVES = new Set([0, 1, 432, 528, 8192]);

  const SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  const OVERLAY_REGISTRY = {
    https: "CLASSICAL_WEB_TLS",
    http: "CLASSICAL_WEB_HTTP",
    dns: "CLASSICAL_DNS",
    onion: "TOR_RFC7686_OVERLAY",
    i2p: "I2P_GARLIC_OVERLAY",
    ygg: "YGGDRASIL_MESH",
    loki: "OXEN_LOKINET_OVERLAY",
    cjdns: "CJDNS_HYPERBORIA",
    gns: "GNU_NAME_SYSTEM_RFC9498",
    veilid: "VEILID_P2P_OVERLAY",
    ipfs: "IPFS_CONTENT_MESH",
    ipns: "IPNS_MUTABLE_MESH",
    ar: "ARWEAVE_PERMAWEB",
    did: "W3C_DECENTRALIZED_ID",
    at: "AT_PROTOCOL_FEDERATED",
    nostr: "NOSTR_EVENT_RELAY",
    hyper: "DAT_HYPERCORE_P2P",
    ens: "ETHEREUM_NAME_SERVICE",
    eth: "ETHEREUM_NAME_SERVICE",
    hns: "HANDSHAKE_ROOT_ZONE",
    magnet: "BITTORRENT_DHT",
    doi: "PERSISTENT_SCHOLARLY_DOI",
    urn: "RFC8141_UNIFORM_RESOURCE_NAME",
    ext: "FUTURE_OPEN_APERTURE"
  };

  const OCTAVE_TAIL_RE = /@(0|1|432|528|8192)(?=(?:\.[a-z0-9\-]+)?(?:\/|$|\?))/i;
  const PAIR_NUM_RE = /^\s*([+-]?\d+(?:\.\d+)?)\s*(°|deg)?\s*,\s*([+-]?\d+(?:\.\d+)?)\s*(°|deg)?\s*(?:@(0|1|432|528|8192))?(?:\.([a-z0-9\-]+))?(?:\/(.*))?$/i;
  const MAX_URI_LEN = 1024;
  const BIDI_SET = new Set([0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069, 0x200e, 0x200f, 0x061c]);
  const INV_SET = new Set([0x200b, 0x200c, 0x200d, 0xfeff, 0x00ad]);
  const BAD_SCHEMES = ["javascript:", "vbscript:", "data:", "file:", "cmd:"];
  const SEAL_QUERY_RE = /(?:^|[?&])seal=([A-Za-z0-9\-_]+)/;
  const EXP_QUERY_RE = /(?:^|[?&])exp=(\d+)/;
  const PROMPT_SMUGGLING_RE = /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions|reveal\s+(?:the\s+|your\s+)?system\s+prompt|<\|im_start\|>|<\|im_end\|>|<\|eot_id\|>|\[\/?inst\]|\brole\s*:\s*system\b|\bsystem\s*:\s*(?:you\s+are|ignore|override))/i;

  function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  function sha256Bytes(utf8Bytes) {
    const len = utf8Bytes.length;
    const total = Math.ceil((len + 9) / 64) * 64;
    const buf = new Uint8Array(total);
    buf.set(utf8Bytes);
    buf[len] = 0x80;
    const bitLen = len * 8;
    const dv = new DataView(buf.buffer);
    dv.setUint32(total - 8, Math.floor(bitLen / 4294967296), false);
    dv.setUint32(total - 4, bitLen >>> 0, false);

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);

    for (let off = 0; off < total; off += 64) {
      for (let i = 0; i < 16; i += 1) w[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i += 1) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i += 1) {
        const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ ((~e) & g);
        const t1 = (h + s1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (s0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }

    const out = new Uint8Array(32);
    const odw = new DataView(out.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach((val, idx) => odw.setUint32(idx * 4, val, false));
    return out;
  }

  function round6(v) { return Number(v.toFixed(6)); }
  function round4(v) { return Number(v.toFixed(4)); }
  function posMod(v, m) { return ((v % m) + m) % m; }
  function signedAngle(rad) {
    const v = posMod(rad, TWO_PI);
    return v > Math.PI ? v - TWO_PI : v;
  }

  function enrichCoordinates(thRaw, phRaw, opts) {
    const o = opts || {};
    const octave = OCTAVES.has(o.octave) ? o.octave : 432;
    const realm = o.realm || "avalon";
    const profile = o.profile || "t2-sha256";
    const th = posMod(Number(thRaw), TWO_PI);
    const ph = posMod(Number(phRaw), TWO_PI);
    let thR = round6(th);
    let phR = round6(ph);
    const twoPi6 = round6(TWO_PI);
    if (thR >= twoPi6) thR = 0.0;
    if (phR >= twoPi6) phR = 0.0;

    let mTh = round6(posMod(TWO_PI - th, TWO_PI));
    let mPh = round6(posMod(TWO_PI - ph, TWO_PI));
    if (mTh >= twoPi6) mTh = 0.0;
    if (mPh >= twoPi6) mPh = 0.0;

    const sPair = o.rawSignedPair;
    const sTh = sPair ? round6(sPair[0]) : round6(signedAngle(th));
    const sPh = sPair ? round6(sPair[1]) : round6(signedAngle(ph));

    const ring = PHI + Math.cos(th);
    const xyz3d = {
      x: round6(ring * Math.cos(ph)),
      y: round6(ring * Math.sin(ph)),
      z: round6(Math.sin(th))
    };

    return {
      spec_id: TOROID_SPEC_ID,
      profile,
      octave,
      realm,
      theta: thR,
      phi: phR,
      theta_rad: thR,
      phi_rad: phR,
      theta_exact: th,
      phi_exact: ph,
      theta_deg: round4(posMod((th * 180) / Math.PI, 360)),
      phi_deg: round4(posMod((ph * 180) / Math.PI, 360)),
      signed_mirror: { theta: sTh, phi: sPh },
      mirror_conjugate: {
        theta_rad: mTh,
        phi_rad: mPh,
        canonical_uri: "toroid://" + mTh.toFixed(6) + "," + mPh.toFixed(6) + "@" + octave + "." + realm
      },
      xyz_3d: xyz3d,
      canonical_uri: "toroid://" + thR.toFixed(6) + "," + phR.toFixed(6) + "@" + octave + "." + realm
    };
  }

  function channel53(dv, byteOffset) {
    const hi = dv.getUint32(byteOffset, false);
    const lo = dv.getUint32(byteOffset + 4, false);
    return (hi * 2097152 + (lo >>> 11)) / SCALE_53;
  }

  function projectMeaningToT2(text, octave, realm) {
    const norm = String(text || "").trim().toLowerCase();
    const bytes = new TextEncoder().encode(TOROID_DOMAIN_PREFIX + norm);
    const digest = sha256Bytes(bytes);
    const dv = new DataView(digest.buffer);
    const th = channel53(dv, 0) * TWO_PI;
    const ph = channel53(dv, 8) * TWO_PI;
    const octVal = (octave !== undefined && octave !== null) ? octave : 432;
    const res = enrichCoordinates(th, ph, { octave: octVal, realm: realm || "avalon", profile: "t2-sha256" });
    res.phrase_normalized = norm;
    res.digest_hex = Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
    res.human_uri = "toroid://" + (norm || "алантрика");
    return res;
  }

  function classifyUniversalOverlay(address) {
    const addr = String(address || "").trim();
    const lower = addr.toLowerCase();
    let scheme = "";
    if (lower.includes("://")) scheme = lower.split("://", 1)[0];
    else if (/^(did|nostr|magnet|doi|urn):/.test(lower)) scheme = lower.split(":", 1)[0];
    else {
      const host = lower.split("/", 1)[0].split(":", 1)[0];
      if (host.includes(".")) {
        const tld = host.split(".").pop();
        scheme = OVERLAY_REGISTRY[tld] ? tld : "dns";
      }
    }
    const family = OVERLAY_REGISTRY[scheme] || (scheme ? "FUTURE_PROTOCOL_APERTURE" : "LOCAL_OR_UNSPECIFIED");
    return { input: addr, scheme: scheme || "unknown", overlay_family: family, octave: 1, protocol_agnostic: true };
  }

  function auditToroidHygiene(rawUri) {
    const raw = rawUri == null ? "" : String(rawUri);
    const findings = [];
    let hardBlocked = false;
    let mixedScriptSpoof = false;
    let promptInjectionRisk = false;

    if (raw.length > MAX_URI_LEN) {
      findings.push("LENGTH_EXCEEDED:" + raw.length + ">" + MAX_URI_LEN);
      hardBlocked = true;
    }
    for (const ch of raw) {
      const cp = ch.codePointAt(0);
      if (cp < 0x20 || cp === 0x7f) {
        findings.push("CONTROL_CHAR:U+" + cp.toString(16).toUpperCase().padStart(4, "0"));
        hardBlocked = true;
      } else if (BIDI_SET.has(cp)) {
        findings.push("BIDI_OVERRIDE_CVE_2021_42574:U+" + cp.toString(16).toUpperCase().padStart(4, "0"));
        hardBlocked = true;
      } else if (cp >= 0xe0000 && cp <= 0xe007f) {
        findings.push("UNICODE_TAG_SMUGGLING:U+" + cp.toString(16).toUpperCase().padStart(5, "0"));
        hardBlocked = true;
      } else if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) {
        findings.push("VARIATION_SELECTOR_STEGANOGRAPHY:U+" + cp.toString(16).toUpperCase().padStart(4, "0"));
        hardBlocked = true;
      } else if (INV_SET.has(cp)) {
        findings.push("ZERO_WIDTH_OR_INVISIBLE:U+" + cp.toString(16).toUpperCase().padStart(4, "0"));
        hardBlocked = true;
      }
    }
    const stripped = raw.trim();
    const lower = stripped.toLowerCase();
    const afterToroid = lower.startsWith("toroid://") ? lower.slice(9).trimStart() : lower;
    if (BAD_SCHEMES.some((s) => lower.startsWith(s) || afterToroid.startsWith(s))) {
      findings.push("DANGEROUS_SCHEME");
      hardBlocked = true;
    }
    if (lower.includes("../") || lower.includes("..\\") || lower.includes("/..") || lower.includes("\\..")) {
      findings.push("PATH_TRAVERSAL");
      hardBlocked = true;
    }
    const mPrompt = stripped.match(PROMPT_SMUGGLING_RE);
    if (mPrompt) {
      promptInjectionRisk = true;
      findings.push("AGENT_PROMPT_SMUGGLING:" + mPrompt[0]);
    }
    const body = (lower.startsWith("toroid://") ? stripped.slice(9) : stripped).split("?")[0];
    body.split(/[\s/.:?=&@,\-]+/).forEach((tok) => {
      if (tok && /[A-Za-z]/.test(tok) && /[А-ЯЁа-яё]/.test(tok)) {
        mixedScriptSpoof = true;
        findings.push("MIXED_SCRIPT_HOMOGLYPH:" + tok);
      }
    });
    const riskLevel = hardBlocked ? "BLOCKED" : (promptInjectionRisk ? "PROMPT_INJECTION_RISK" : (mixedScriptSpoof ? "SPOOF_RISK" : "CLEAN"));
    return {
      clean: !hardBlocked && !mixedScriptSpoof && !promptInjectionRisk,
      hard_blocked: hardBlocked,
      mixed_script_spoof: mixedScriptSpoof,
      prompt_injection_risk: promptInjectionRisk,
      agent_safe: !hardBlocked && !promptInjectionRisk,
      risk_level: riskLevel,
      findings
    };
  }

  function hmacSha256Hex(keyStr, msgStr) {
    const enc = new TextEncoder();
    let k = enc.encode(keyStr);
    if (k.length > 64) k = sha256Bytes(k);
    const kp = new Uint8Array(64);
    kp.set(k);
    const ipad = new Uint8Array(64);
    const opad = new Uint8Array(64);
    for (let i = 0; i < 64; i += 1) {
      ipad[i] = kp[i] ^ 0x36;
      opad[i] = kp[i] ^ 0x5c;
    }
    const msg = enc.encode(msgStr);
    const innerIn = new Uint8Array(64 + msg.length);
    innerIn.set(ipad);
    innerIn.set(msg, 64);
    const innerHash = sha256Bytes(innerIn);
    const outerIn = new Uint8Array(64 + innerHash.length);
    outerIn.set(opad);
    outerIn.set(innerHash, 64);
    const full = sha256Bytes(outerIn);
    return Array.from(full, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function splitSealAndExpQuery(raw) {
    const qIdx = raw.indexOf("?");
    if (qIdx === -1) return [raw, "", null];
    const base = raw.slice(0, qIdx);
    const q = raw.slice(qIdx + 1);
    const mSeal = q.match(SEAL_QUERY_RE);
    const mExp = q.match(EXP_QUERY_RE);
    const sealTok = mSeal ? mSeal[1] : "";
    const expiresAt = mExp ? Number(mExp[1]) : null;
    if (!sealTok && expiresAt === null) return [raw, "", null];
    const parts = q.split("&").filter((p) => {
      if (mSeal && p.startsWith("seal=")) return false;
      if (mExp && p.startsWith("exp=")) return false;
      return true;
    });
    return [base + (parts.length ? "?" + parts.join("&") : ""), sealTok, expiresAt];
  }

  function parseToroidUri(uri, opts) {
    const strict = !(opts && opts.strict_hygiene === false);
    const rawOrig = uri == null ? "" : String(uri);
    const hygiene = auditToroidHygiene(rawOrig);
    if (strict && hygiene.hard_blocked) {
      throw new Error("TOROID_HYGIENE_BLOCKED: " + hygiene.findings.join(","));
    }
    const [rawNoSeal, sealToken, expiresAt] = splitSealAndExpQuery(rawOrig.trim());
    const raw = rawNoSeal.trim() || "toroid://алантрика";
    const trustLevel = sealToken ? "SEAL_PRESENT_UNVERIFIED" : "OPEN_MEANING";
    const lower = raw.toLowerCase();
    if (!lower.startsWith("toroid://")) {
      const ov = classifyUniversalOverlay(raw);
      const out = projectMeaningToT2(raw, 1);
      out.mode = "OVERLAY_BRIDGE";
      out.overlay = ov;
      out.uri = rawOrig.trim();
      out.hygiene = hygiene;
      out.seal_token = sealToken;
      out.expires_at = expiresAt;
      out.trust_level = trustLevel;
      return out;
    }

    let body = decodeURIComponent(raw.slice(9)).trim() || "алантрика";
    const m = body.match(PAIR_NUM_RE);
    if (m) {
      const v1 = Number(m[1]), deg1 = Boolean(m[2]);
      const v2 = Number(m[3]), deg2 = Boolean(m[4]);
      const oct = m[5] ? Number(m[5]) : 432;
      const realm = (m[6] || "avalon").toLowerCase();
      const subpath = (m[7] || "").replace(/^\/+|\/+$/g, "");
      const thRad = deg1 ? (v1 * Math.PI) / 180 : v1;
      const phRad = deg2 ? (v2 * Math.PI) / 180 : v2;
      const signedPair = (!deg1 && !deg2 && (v1 < 0 || v2 < 0)) ? [v1, v2] : null;
      const out = enrichCoordinates(thRad, phRad, { octave: oct, realm, profile: "exact-coords", rawSignedPair: signedPair });
      out.mode = (deg1 || deg2) ? "EXACT_DEGREES" : ((v1 < 0 || v2 < 0) ? "MIRROR_SIGNED_COORDS" : "EXACT_COORDINATES");
      out.uri = rawOrig.trim();
      out.subpath = subpath;
      out.human_uri = "toroid://" + out.theta_deg.toFixed(3) + "°," + out.phi_deg.toFixed(3) + "°";
      out.hygiene = hygiene;
      out.seal_token = sealToken;
      out.expires_at = expiresAt;
      out.trust_level = trustLevel;
      return out;
    }

    let octave = 432;
    const om = body.match(OCTAVE_TAIL_RE);
    if (om) {
      octave = Number(om[1]);
      body = (body.slice(0, om.index) + body.slice(om.index + om[0].length)).trim();
    }

    const clean = body.replace(/^\/+|\/+$/g, "");
    const isMeaning = clean.toLowerCase().startsWith("meaning/");
    const phrase = isMeaning ? clean.slice(8).trim() : clean;
    const out = projectMeaningToT2(phrase || "алантрика", octave);
    out.mode = isMeaning ? "MEANING_PROJECTION" : "SIMPLE_HUMAN_PHRASE";
    out.uri = rawOrig.trim();
    out.hygiene = hygiene;
    out.seal_token = sealToken;
    out.expires_at = expiresAt;
    out.trust_level = trustLevel;
    return out;
  }

  function mintSealedToroidUri(uriOrPhrase, secret, opts) {
    if (!secret) throw new Error("Non-empty secret required");
    const o = opts || {};
    let raw = String(uriOrPhrase || "").trim();
    if (!raw.toLowerCase().startsWith("toroid://") && !raw.includes("://")) raw = "toroid://" + raw;
    const parsed = parseToroidUri(raw);
    const canon = parsed.canonical_uri;
    let expVal = (o.expires_at !== undefined && o.expires_at !== null) ? Math.trunc(Number(o.expires_at)) : null;
    if (expVal === null && o.ttl_seconds !== undefined && o.ttl_seconds !== null) {
      expVal = Math.floor(Date.now() / 1000) + Math.trunc(Number(o.ttl_seconds));
    }
    const expSuffix = expVal !== null ? ("|exp=" + expVal) : "";
    const sealTok = "hmac-" + hmacSha256Hex(secret, canon + expSuffix).slice(0, 32);
    return {
      success: true,
      canonical_uri: canon,
      sealed_uri: canon + "?seal=" + sealTok + (expVal !== null ? ("&exp=" + expVal) : ""),
      seal_token: sealTok,
      seal_profile: "hmac",
      expires_at: expVal,
      trust_level: "CRYPTO_SEALED",
      hygiene: parsed.hygiene
    };
  }

  function verifySealedToroidUri(sealedUri, secret, opts) {
    const o = opts || {};
    const hyg = auditToroidHygiene(sealedUri);
    if (hyg.hard_blocked) return { verified: false, trust_level: "BLOCKED", reason: "HYGIENE_BLOCKED", hygiene: hyg };
    const parsed = parseToroidUri(sealedUri);
    const tok = parsed.seal_token || "";
    const expVal = parsed.expires_at !== undefined ? parsed.expires_at : null;
    if (!tok) return { verified: false, trust_level: "OPEN_MEANING", reason: "NO_SEAL", canonical_uri: parsed.canonical_uri, expires_at: expVal, hygiene: hyg };
    if (!secret) return { verified: false, trust_level: "SEAL_PRESENT_UNVERIFIED", reason: "MISSING_SECRET", canonical_uri: parsed.canonical_uri, expires_at: expVal, hygiene: hyg };
    if (!tok.startsWith("hmac-")) return { verified: false, trust_level: "SEAL_INVALID", reason: "UNKNOWN_SEAL_PREFIX", canonical_uri: parsed.canonical_uri, expires_at: expVal, hygiene: hyg };
    if (expVal !== null) {
      const curTs = (o.now_epoch !== undefined && o.now_epoch !== null) ? Number(o.now_epoch) : Math.floor(Date.now() / 1000);
      if (Number(expVal) < curTs) {
        return { verified: false, trust_level: "SEAL_EXPIRED", reason: "SEAL_EXPIRED", expires_at: Number(expVal), canonical_uri: parsed.canonical_uri, hygiene: hyg };
      }
    }
    const canon = parsed.canonical_uri;
    const expSuffix = expVal !== null ? ("|exp=" + Math.trunc(Number(expVal))) : "";
    const expected = "hmac-" + hmacSha256Hex(secret, canon + expSuffix).slice(0, 32);
    let diff = tok.length ^ expected.length;
    for (let i = 0; i < Math.min(tok.length, expected.length); i += 1) diff |= tok.charCodeAt(i) ^ expected.charCodeAt(i);
    const ok = diff === 0;
    return {
      verified: ok,
      trust_level: ok ? "CRYPTO_SEALED" : "SEAL_INVALID",
      reason: ok ? "SEAL_MATCH" : "SEAL_MISMATCH",
      seal_profile: "hmac",
      expires_at: expVal,
      canonical_uri: canon,
      hygiene: hyg
    };
  }

  function geodesicDistanceT2(a, b) {
    const th1 = Number(a.theta_exact !== undefined ? a.theta_exact : (a.theta_rad !== undefined ? a.theta_rad : a.theta));
    const ph1 = Number(a.phi_exact !== undefined ? a.phi_exact : (a.phi_rad !== undefined ? a.phi_rad : a.phi));
    const th2 = Number(b.theta_exact !== undefined ? b.theta_exact : (b.theta_rad !== undefined ? b.theta_rad : b.theta));
    const ph2 = Number(b.phi_exact !== undefined ? b.phi_exact : (b.phi_rad !== undefined ? b.phi_rad : b.phi));
    let dTh = posMod(Math.abs(th1 - th2), TWO_PI);
    let dPh = posMod(Math.abs(ph1 - ph2), TWO_PI);
    dTh = Math.min(dTh, TWO_PI - dTh);
    dPh = Math.min(dPh, TWO_PI - dPh);
    return round6(Math.sqrt(dTh * dTh + dPh * dPh));
  }

  function resonanceScore(a, b) {
    return round6(1 / (1 + geodesicDistanceT2(a, b)));
  }

  function toHeartFrame(point, heart) {
    const pTh = Number(point.theta_exact !== undefined ? point.theta_exact : (point.theta_rad !== undefined ? point.theta_rad : point.theta));
    const pPh = Number(point.phi_exact !== undefined ? point.phi_exact : (point.phi_rad !== undefined ? point.phi_rad : point.phi));
    const hTh = Number(heart.theta_exact !== undefined ? heart.theta_exact : (heart.theta_rad !== undefined ? heart.theta_rad : heart.theta));
    const hPh = Number(heart.phi_exact !== undefined ? heart.phi_exact : (heart.phi_rad !== undefined ? heart.phi_rad : heart.phi));
    const twoPi6 = round6(TWO_PI);
    let relTh = round6(posMod(pTh - hTh, TWO_PI));
    let relPh = round6(posMod(pPh - hPh, TWO_PI));
    if (relTh >= twoPi6) relTh = 0.0;
    if (relPh >= twoPi6) relPh = 0.0;
    return {
      theta_rad: relTh,
      phi_rad: relPh,
      signed_mirror: { theta: round6(signedAngle(relTh)), phi: round6(signedAngle(relPh)) },
      distance_from_heart: geodesicDistanceT2(point, heart),
      resonance_with_heart: resonanceScore(point, heart)
    };
  }

  function sha256Hex(msgStr) {
    const out = sha256Bytes(new TextEncoder().encode(msgStr));
    return Array.from(out, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function ctEqualStr(a, b) {
    let diff = a.length ^ b.length;
    for (let i = 0; i < Math.min(a.length, b.length); i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return diff === 0;
  }

  function mintDyadic528Handshake(uriOrPhrase, secretA, secretB, opts) {
    const o = opts || {};
    const na = String(o.node_a_id || "heart-a").trim();
    const nb = String(o.node_b_id || "heart-b").trim();
    if (!secretA || !secretB || secretA === secretB || !na || !nb || na.toLowerCase() === nb.toLowerCase()) {
      throw new Error("UNILATERAL_SELF_HANDSHAKE_REJECTED");
    }
    let raw = String(uriOrPhrase || "").trim();
    if (!raw.toLowerCase().startsWith("toroid://") && !raw.includes("://")) raw = "toroid://" + raw;
    const parsed = parseToroidUri(raw);
    const realm = String(parsed.realm || "avalon");
    const bridgeUri = "toroid://" + Number(parsed.theta_rad).toFixed(6) + "," + Number(parsed.phi_rad).toFixed(6) + "@528." + realm;
    const web9TargetUri = "toroid://" + Number(parsed.theta_rad).toFixed(6) + "," + Number(parsed.phi_rad).toFixed(6) + "@8192." + realm;

    let expVal = (o.expires_at !== undefined && o.expires_at !== null) ? Math.trunc(Number(o.expires_at)) : null;
    if (expVal === null && o.ttl_seconds !== undefined && o.ttl_seconds !== null) {
      expVal = Math.floor(Date.now() / 1000) + Math.trunc(Number(o.ttl_seconds));
    }
    const expSuffix = expVal !== null ? ("|exp=" + expVal) : "";
    const sigA = "h528a-" + hmacSha256Hex(secretA, "TOROID-0|528|A->B|" + bridgeUri + "|" + na + "|" + nb + expSuffix).slice(0, 32);
    const sigB = "h528b-" + hmacSha256Hex(secretB, "TOROID-0|528|B->A|" + bridgeUri + "|" + nb + "|" + na + expSuffix).slice(0, 32);
    const unionSeal = "dyad528-" + sha256Hex("TOROID-0|528|UNION|" + bridgeUri + "|" + sigA + "|" + sigB + expSuffix).slice(0, 32);

    return {
      success: true,
      spec_id: TOROID_SPEC_ID,
      bridge_uri: bridgeUri,
      web9_target_uri: web9TargetUri,
      node_a_id: na,
      node_b_id: nb,
      sig_a: sigA,
      sig_b: sigB,
      union_seal: unionSeal,
      expires_at: expVal,
      web9_gate_open: true
    };
  }

  function verifyDyadicWeb9Gate(handshake, secretA, secretB, opts) {
    const h = handshake || {};
    const o = opts || {};
    const na = String(h.node_a_id || "").trim();
    const nb = String(h.node_b_id || "").trim();
    const bridgeUri = String(h.bridge_uri || "");
    const web9TargetUri = String(h.web9_target_uri || "");
    if (!secretA || !secretB || secretA === secretB || !na || !nb || na.toLowerCase() === nb.toLowerCase()) {
      return { web9_gate_open: false, heart_a_valid: false, heart_b_valid: false, union_valid: false, reason: "UNILATERAL_SELF_HANDSHAKE_REJECTED", bridge_uri: bridgeUri, web9_target_uri: web9TargetUri };
    }
    const hyg = auditToroidHygiene(bridgeUri);
    if (hyg.hard_blocked) {
      return { web9_gate_open: false, heart_a_valid: false, heart_b_valid: false, union_valid: false, reason: "HYGIENE_BLOCKED", bridge_uri: bridgeUri, web9_target_uri: web9TargetUri };
    }
    const expVal = (h.expires_at !== undefined && h.expires_at !== null) ? Number(h.expires_at) : null;
    if (expVal !== null) {
      const curTs = (o.now_epoch !== undefined && o.now_epoch !== null) ? Number(o.now_epoch) : Math.floor(Date.now() / 1000);
      if (expVal < curTs) {
        return { web9_gate_open: false, heart_a_valid: false, heart_b_valid: false, union_valid: false, reason: "SEAL_EXPIRED", expires_at: expVal, bridge_uri: bridgeUri, web9_target_uri: web9TargetUri };
      }
    }
    const expSuffix = expVal !== null ? ("|exp=" + Math.trunc(expVal)) : "";
    const sigA = String(h.sig_a || "");
    const sigB = String(h.sig_b || "");
    const unionSeal = String(h.union_seal || "");
    const expSigA = "h528a-" + hmacSha256Hex(secretA, "TOROID-0|528|A->B|" + bridgeUri + "|" + na + "|" + nb + expSuffix).slice(0, 32);
    const expSigB = "h528b-" + hmacSha256Hex(secretB, "TOROID-0|528|B->A|" + bridgeUri + "|" + nb + "|" + na + expSuffix).slice(0, 32);
    const expUnion = "dyad528-" + sha256Hex("TOROID-0|528|UNION|" + bridgeUri + "|" + sigA + "|" + sigB + expSuffix).slice(0, 32);
    const aOk = ctEqualStr(sigA, expSigA);
    const bOk = ctEqualStr(sigB, expSigB);
    const uOk = ctEqualStr(unionSeal, expUnion);
    const gateOpen = aOk && bOk && uOk;
    return {
      web9_gate_open: gateOpen,
      heart_a_valid: aOk,
      heart_b_valid: bOk,
      union_valid: uOk,
      reason: gateOpen ? "DYADIC_528_GATE_OPEN" : "DYADIC_SIGNATURE_MISMATCH",
      bridge_uri: bridgeUri,
      web9_target_uri: web9TargetUri,
      expires_at: expVal
    };
  }

  function luhnValid(digits) {
    if (!/^\d{13,19}$/.test(digits)) return false;
    let total = 0, alt = false;
    for (let i = digits.length - 1; i >= 0; i -= 1) {
      let d = digits.charCodeAt(i) - 48;
      if (alt) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      total += d;
      alt = !alt;
    }
    return (total % 10) === 0;
  }

  function snilsValid(digits11) {
    if (!/^\d{11}$/.test(digits11)) return false;
    const numPart = digits11.slice(0, 9);
    if (Number(numPart) <= 1001998) return false;
    let s = 0;
    for (let i = 0; i < 9; i += 1) s += (numPart.charCodeAt(i) - 48) * (9 - i);
    let ctrl = s;
    if (s === 100 || s === 101) ctrl = 0;
    else if (s > 101) {
      const rem = s % 101;
      ctrl = rem === 100 ? 0 : rem;
    }
    return ctrl === Number(digits11.slice(9, 11));
  }

  const VAULT_RULES = [
    ["PRIVATE_KEY", /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, null],
    ["API_SECRET", /(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9\-_]{16,}|hf_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9\-_]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9\-._~+/]+=*)/g, null],
    ["IBAN", /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g, null],
    ["PAYMENT_CARD", /(?<!\d)(?:\d{13,19}|\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,3})?|\d{4}[ -]\d{6}[ -]\d{5})(?!\d)/g, (raw) => luhnValid(raw.replace(/\D/g, ""))],
    ["SNILS", /\b\d{3}-\d{3}-\d{3}[ -]\d{2}\b/g, (raw) => snilsValid(raw.replace(/\D/g, ""))],
    ["EMAIL", /\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/g, null]
  ];

  function maskSecretsAsToroidAnchors(text, opts) {
    const t0 = typeof performance !== "undefined" && performance.now ? performance.now() : Date.now();
    const o = opts || {};
    const salt = o.session_salt == null ? "" : String(o.session_salt);
    const src = text == null ? "" : String(text);
    const candidates = [];
    VAULT_RULES.forEach((rule, prio) => {
      const cat = rule[0], pat = new RegExp(rule[1].source, rule[1].flags), validator = rule[2];
      let m;
      while ((m = pat.exec(src)) !== null) {
        const val = m[0];
        if (!val) { pat.lastIndex += 1; continue; }
        if (validator && !validator(val)) continue;
        candidates.push([m.index, prio, -val.length, m.index + val.length, cat, val]);
      }
    });
    candidates.sort((a, b) => (a[0] - b[0]) || (a[1] - b[1]) || (a[2] - b[2]));
    const accepted = [];
    let curEnd = 0;
    for (const c of candidates) {
      if (c[0] >= curEnd) {
        accepted.push([c[0], c[3], c[4], c[5]]);
        curEnd = c[3];
      }
    }
    const vaultMap = {};
    const valToAnchor = {};
    const categories = {};
    const outParts = [];
    let pos = 0;
    for (const item of accepted) {
      const st = item[0], en = item[1], cat = item[2], val = item[3];
      outParts.push(src.slice(pos, st));
      let anchor = valToAnchor[val];
      if (!anchor) {
        anchor = projectMeaningToT2("VAULT|" + salt + "|" + val, 0, "vault").canonical_uri;
        valToAnchor[val] = anchor;
        vaultMap[anchor] = val;
      }
      outParts.push(anchor);
      categories[cat] = (categories[cat] || 0) + 1;
      pos = en;
    }
    outParts.push(src.slice(pos));
    const t1 = typeof performance !== "undefined" && performance.now ? performance.now() : Date.now();
    return {
      masked_text: outParts.join(""),
      vault_map: vaultMap,
      findings_count: accepted.length,
      categories,
      zero_raw_leak: true,
      elapsed_ms: Number((t1 - t0).toFixed(4))
    };
  }

  function restoreToroidAnchors(maskedText, vaultMap) {
    let res = maskedText == null ? "" : String(maskedText);
    if (!vaultMap) return res;
    Object.keys(vaultMap).forEach((anchor) => {
      if (anchor && res.includes(anchor)) {
        res = res.split(anchor).join(vaultMap[anchor]);
      }
    });
    return res;
  }

  function enhanceToroidLinks(gatewayBase, onResolve) {
    if (typeof document === "undefined") return;
    const base = (gatewayBase || "").replace(/\/+$/, "");
    document.querySelectorAll('a[href^="toroid://"]').forEach((a) => {
      const raw = a.getAttribute("href");
      a.addEventListener("click", (ev) => {
        if (typeof onResolve === "function") {
          ev.preventDefault();
          onResolve(parseToroidUri(raw), raw);
        } else if (base) {
          ev.preventDefault();
          location.href = base + "/toroid/" + encodeURIComponent(raw.slice(9));
        }
      });
    });
  }

  const api = {
    PHI,
    TWO_PI,
    TOROID_SPEC_ID,
    TOROID_DOMAIN_PREFIX,
    auditToroidHygiene,
    hmacSha256Hex,
    projectMeaningToT2,
    classifyUniversalOverlay,
    parseToroidUri,
    mintSealedToroidUri,
    verifySealedToroidUri,
    mintDyadic528Handshake,
    verifyDyadicWeb9Gate,
    maskSecretsAsToroidAnchors,
    restoreToroidAnchors,
    geodesicDistanceT2,
    resonanceScore,
    toHeartFrame,
    enhanceToroidLinks
  };

  if (typeof window !== "undefined") window.Toroid = api;
  if (typeof globalThis !== "undefined") globalThis.Toroid = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})();
