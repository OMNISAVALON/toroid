# TOROID-0: Open Toroidal Phase-Addressing Specification (`toroid://` • Closed Manifold $0 \equiv 2\pi$ • `Web4 <-> Web8+`)

> **Хроно-Паспорт документа:** Создан: `2026-12-13` • Единый Исток: **`TOROID-0` («Точка Ноль» • $0 \equiv 2\pi$)** • Статус: **Open Public-Good Specification (`CC0-1.0 / MIT`)**  
> **Пространство / Имя:** **Torosphere («Торосфера»)** • Схема URI: `toroid://`  
> **Экосистема-инициатор:** **OMNISAVALON** (`AVALON.OS` • `ОМД-432` • `КЛГ-432` • `КПФ-432`)  
> **Автор-первооткрыватель:** **Ігор Дєточевський • Игорь Деточевский • Ihor Dietochevskyi** (`OMNISAVALON • C1`)

---

## 1. Abstract & Architectural Philosophy ("Simplicity Outside x Multidimensional Lattice Inside")

Conventional web addressing (`https://`) resolves to a **server location** mediated by hierarchical authorities (ICANN registrars, DNS operators, Certificate Authorities). Overlay identifiers (`.onion` per RFC 7686, `ipfs://` CIDs, `did:`) eliminate single-registrar control, yet remain **opaque byte strings or transport-specific handles** that carry no intrinsic geometric proximity, multi-scale octave binding, or unified cross-overlay hygiene firewall.

**`TOROID-0` (`toroid://`)** defines a single, unified, zero-dependency deterministic addressing, semantic-topology, and cryptographic verification layer defined over a closed Golden 2-Torus $T^2(\theta, \varphi)$ ($\partial T^2 = \emptyset$) extended across five discrete scale octaves $\Omega = \{0, 1, 432, 528, 8192\}$:

- **Point Zero (`0`, where $0 \equiv 2\pi$):** Topologically on a closed torus there is neither beginning nor end — `0` is simultaneously origin and return, emptiness and fullness (`(0.0, 0.0)` center), following open-standard origin numbering (PEP 0, BIP-0000) while standing free of legacy server and single-authority boundaries.

- **Simplicity Outside:** Humans and AI agents write concise everyday links such as `toroid://любовь`, `toroid://meaning/Solar Resonance`, `toroid://137.508°,216.000°`, or `-0.23956,0.23956.avalon`.
- **Multidimensional Lattice Inside:** Every address deterministically projects to canonical angular coordinates $(\theta, \varphi) \in [0, 2\pi)^2$, human degrees $[0^\circ, 360^\circ)$, bipolar mirror coordinates `signed_mirror` $(-\pi, \pi]$, an antipodal `mirror_conjugate` $(2\pi - \theta, 2\pi - \varphi)$, a 3D Golden Torus point $(x, y, z)$ with major radius $R = \Phi = \frac{1+\sqrt{5}}{2}$ and minor radius $r = 1.0$, a flat-torus geodesic metric $d_{T^2}$, and a **Relative Heart Frame** (`to_heart_frame`) where every observer is `(0.0, 0.0)` of their own local map.
- **Transport-Agnostic Bridge (`Web4 <-> Web8+`):** External protocols (HTTP/DNS, Tor, I2P, Lokinet, Yggdrasil, Veilid, GNS, IPFS, Arweave, W3C DID, AT Protocol, Nostr, Hypercore, ENS, Handshake, DOI/URN) map into Octave `@1` without lock-in to any single network.

*Коротко по-русски:* **`toroid://` («Торосфера»)** переносит адресацию с «зависимости от сервера и регистратора» на **детерминированную координату на Золотом Тороиде $T^2 \times \Omega$**, объединяя простой человеческий ввод снаружи и строгую крипто-математическую топологию, постквантовую защиту (`КПФ-432`) и мост ко всем мировым сетям (`@1`) внутри.

---

## 2. Formal URI Grammar (ABNF, RFC 5234)

```abnf
toroid-uri       = "toroid://" toroid-target [ toroid-query ]
toroid-target    = coord-target / meaning-target / phrase-target

coord-target     = angle-val "," angle-val [ octave-tag ] [ "." realm-label ] [ "/" sub-path ]
angle-val        = [ "+" / "-" ] 1*DIGIT [ "." 1*DIGIT ] [ "°" / "deg" ]

meaning-target   = "meaning/" 1*( UTF8-char ) [ octave-tag ] [ "/" ]
phrase-target    = 1*( UTF8-char ) [ octave-tag ] [ "/" ]

octave-tag       = "@" ( "0" / "1" / "432" / "528" / "8192" )
realm-label      = 1*( ALPHA / DIGIT / "-" )      ; default: "avalon"
sub-path         = *( pchar / "/" )

toroid-query     = "?" query-param *( "&" query-param )
query-param      = seal-param / exp-param / ext-param
seal-param       = "seal=" seal-prefix "-" 1*( ALPHA / DIGIT / "-" / "_" )
seal-prefix      = "hmac" / "agls" / "pqc"
exp-param        = "exp=" 1*DIGIT                  ; optional UTC Unix epoch seconds (anti-replay)
ext-param        = 1*unreserved "=" *unreserved
```

### Canonical Input Forms & Normalization
1. **Simple Human Phrase:** `toroid://любовь`, `toroid://Love`, `toroid://cosmolingua.avalon` (`@432` default octave).
2. **Explicit Semantic Phrase:** `toroid://meaning/Алантрика@8192` -> strips `meaning/`, normalizes UTF-8 via `strip().casefold()` (`trim().toLowerCase()` in JS), binds `@8192`.
3. **Human Degrees:** `toroid://137.508°,216.000°@432.avalon` -> converts degrees to radians $\bmod 2\pi$.
4. **Canonical Radians & Bipolar Mirror:** `toroid://-0.23956,0.23956.avalon` -> preserves exact negative bipolar values in `signed_mirror` while normalizing canonical coordinates to `[0, 2pi)`.
5. **External Overlay at Octave `@1`:** Any non-`toroid://` URI (e.g., `https://...`, `onion`, `.i2p`, `ygg://`, `gns://`, `at://`, `veilid://`, `ipfs://`, `did:`, `nostr:`, `doi:`) is classified via `UNIVERSAL_OVERLAY_REGISTRY` at Octave `@1`.
6. **Self-Certifying & Temporal Seals:** `?seal=hmac-<32hex>`, `?seal=agls-<32hex>`, or post-quantum `?seal=pqc-<keyid12>-<bind20>`, optionally paired with `&exp=<unix_epoch>` covered directly inside the signed payload.

---

## 3. Deterministic Mathematical Specification ($T^2 \times \Omega$)

### 3.1 Profiles
- **`t2-sha256` (Open Portable Profile, RFC/NIST FIPS 180-4):** Uses pure SHA-256 so every language (Python, JavaScript, Rust `no_std`, Go, C, browser Web) yields bit-identical coordinates with zero proprietary primitives.
- **`t2-agls432` (AVALON Sovereign Lattice Profile):** Uses `AGLS-432-Phi` (`core/avalon_web8_codecs.py`) over the exact same 2-channel 53-bit extraction layout.

### 3.2 Two-Channel 53-Bit IEEE-754 Toroidal Projection
Given an input phrase $s$:
1. Normalize: $s_{\text{norm}} = \text{casefold}(\text{strip}(s))$ as UTF-8 bytes.
2. Construct domain-separated message: $M = \text{ASCII}(\texttt{"TOROID-0|"}) \parallel \text{UTF8}(s_{\text{norm}})$.
3. Compute 32-byte digest $D = \text{SHA-256}(M)$ (bytes $d_0 \dots d_{31}$).
4. Extract two **non-overlapping** 53-bit unsigned integers in $[0, 2^{53})$ from big-endian 64-bit slices of $D$:
   - $u_\theta = \lfloor \text{uint64\_be}(D[0..7]) / 2^{11} \rfloor$ (`int.from_bytes(D[0:8], "big") >> 11`)
   - $u_\varphi = \lfloor \text{uint64\_be}(D[8..15]) / 2^{11} \rfloor$ (`int.from_bytes(D[8:16], "big") >> 11`)
5. Scale exactly onto $[0, 2\pi)$ using $S_{53} = 2^{53} = 9007199254740992.0$:
   - $\theta = \frac{u_\theta}{2^{53}} \cdot 2\pi \in [0, 2\pi)$
   - $\varphi = \frac{u_\varphi}{2^{53}} \cdot 2\pi \in [0, 2\pi)$
6. Canonical formatting uses 6 decimal places (`round(x, 6)`), wrapping values $\ge \text{round}(2\pi, 6)$ to `0.000000`. All exact comparisons use raw IEEE-754 doubles (`theta_exact`, `phi_exact`).

*Cross-Language Verification:* Conformance against 24 golden vectors in [`docs/toroid_conformance_vectors.json`](toroid_conformance_vectors.json) is verified to **`0.000000`** angular delta across AVALON Python Core, Rust `#![no_std]` C-ABI DLL, Portable Python Kit, and Node.js / Browser JS.

### 3.3 Mirror Duality & 3D Golden Torus Embedding
For any point $(\theta, \varphi) \in [0, 2\pi)^2$:
- **Bipolar Signed Mirror:** $\theta_s = \theta - 2\pi$ if $\theta > \pi$ else $\theta \in (-\pi, \pi]$ (similarly $\varphi_s$).
- **Antipodal Mirror Conjugate:** $\theta^* = (2\pi - \theta) \bmod 2\pi$, $\varphi^* = (2\pi - \varphi) \bmod 2\pi$.
- **3D Embedding ($R = \Phi \approx 1.618033988749895,\; r = 1.0$):**
  $$x = (\Phi + \cos\theta)\cos\varphi,\quad y = (\Phi + \cos\theta)\sin\varphi,\quad z = \sin\theta$$

### 3.4 Flat-Torus Geodesic Metric & Relative Heart Frame
- **Symmetric Geodesic Distance on $T^2$:**
  $$\Delta\theta = \min(|\theta_1 - \theta_2|,\; 2\pi - |\theta_1 - \theta_2|),\quad \Delta\varphi = \min(|\varphi_1 - \varphi_2|,\; 2\pi - |\varphi_1 - \varphi_2|)$$
  $$d_{T^2}(A, B) = \sqrt{\Delta\theta^2 + \Delta\varphi^2} \in [0, \pi\sqrt{2}],\qquad \text{Resonance}(A, B) = \frac{1}{1 + d_{T^2}(A, B)} \in (0, 1]$$
- **Relative Heart Frame (`to_heart_frame(point, heart)`):**
  $$\theta_{\text{rel}} = (\theta_P - \theta_H) \bmod 2\pi,\qquad \varphi_{\text{rel}} = (\varphi_P - \varphi_H) \bmod 2\pi$$
  Every node sees itself at `(0.0, 0.0)` while preserving exact mutual geodesic distances $d_{T^2}$ across all observers.

### 3.5 Point Zero Dual-Seed Geometry & Adaptive Optical Clarity (`PLANE_3_VISION_OPTICS`)
- **Dual-Seed Symmetry (`build_point_zero_mandala_geometry`):** Centered at Point Zero `(0.0, 0.0)` with alabaster light and obsidian dark seed duality surrounded by a 12-petal chromatic ring (`r_in = R / Phi`) and the outer `T1–T9` / `КПФ-432` boundary (`r_wreath = 1.12 * R`), inspired by the dual-harmony mandala artwork of Natasha Dietochevskaya.
- **Adaptive Visual Ergonomics (`compute_optical_clarity_profile`):** Computes exact WCAG 2.1 sRGB relative luminance and contrast ratio ($\ge 7.0$ for AAA legibility) paired with Weber-Fechner logarithmic adaptation across `ambient_lux` (`1..100,000` lx) and `viewer_contrast_sensitivity` to select eye-friendly obsidian/alabaster equilibrium and stroke weights (`domain_scope: COMPUTATIONAL_OPTICS_AND_UI_ERGONOMICS`, `medical_device: False`).

---

## 4. Nested Octave Hierarchy ($\Omega$) & Protocol-Agnostic `@1` Bridge

| Octave | Plane / Role | Purpose |
| :--- | :--- | :--- |
| **`@0`** | Physical / Local Substrate | Hardware/local node anchors (`127.0.0.1`, USB/LAN/ESP32/embedded local state). |
| **`@1`** | Universal External Overlay Bridge | Wraps all classical, anonymized, mesh, content-addressed, and federated URIs without vendor lock-in. |
| **`@432`** | Sovereign Heart Resonance (`Web8`) | Default canonical coordinate plane for meanings, organs, and seals. |
| **`@528`** | Dyadic Mutual-Consent Threshold (`9:11` Union Bridge) | Bilateral 2-of-2 handshake plane required before crossing from `@432` to `@8192` (Web9). |
| **`@8192`** | Deep Lattice / Hyper-Continuum (`Web9+`) | High-granularity knowledge crystals and archival manifolds, entered via mutual `@528` agreement. |

### 4.1 The `9:11` Acoustic Ratio (`432 Hz <-> 528 Hz`) & Bilateral 2-of-2 Web9 Gate
In music acoustics, **`432 Hz`** denotes an orchestral tuning standard (concert pitch `A4 = 432 Hz`), whereas **`528 Hz`** is an individual tone (`C5` when tuned relative to `A4 = 444 Hz`); they belong to distinct scales yet share a clean integer divisor `48 Hz` ($432 = 48 \times 9$, $528 = 48 \times 11$). Their exact frequency ratio $\frac{11}{9}$ defines the **undecimal neutral third** ($\approx 347.4079$ cents, midway between minor and major thirds, beat frequency $96\text{ Hz}$), with digital roots $4+3+2 = 9$ and $5+2+8 \to 6$.

Architecturally inside **`TOROID-0`** and `AVALON.OS`, Octave `@528` models this bridge from single-node coherence (`@432`) into bilateral resonance (`@8192` / Web9) as a strict **2-of-2 mutual-consent cryptographic handshake** (`mint_dyadic_528_handshake` / `verify_dyadic_web9_gate`, and PQC `mint_dyadic_528_pqc_handshake` / `verify_dyadic_web9_pqc_gate`):
- Two distinct hearts/nodes (`node_a_id != node_b_id` with independent keys `secret_a != secret_b` or distinct `КПФ-432` keypairs) cross-sign the `@528` bridge coordinate (`TOROID-0|528|A->B|...` and `TOROID-0|528|B->A|...`).
- Both signatures bind into a unified `union_seal` unlocking `web9_target_uri` at `@8192`; unilateral self-entry (`secret_a == secret_b` or identical node IDs) is rejected (`UNILATERAL_SELF_HANDSHAKE_REJECTED`).

### 4.2 Reversible Toroid-Phase Masking (`@0.vault`) — Safe LLM & Cloud Proxy Flow
In addition to blocking structural Unicode/prompt-smuggling attacks (`T1–T4`), `mask_secrets_as_toroid_anchors` / `restore_toroid_anchors` convert private credentials and PII (`PRIVATE_KEY`, `API_SECRET`, `IBAN`, Luhn-validated `PAYMENT_CARD`, checksum-validated `SNILS`, `EMAIL`) in microseconds into salted Octave `@0` coordinates (`toroid://<theta>,<phi>@0.vault`) before any payload touches an external LLM or cloud proxy:
- **Zero Raw Leakage:** Raw secrets stay exclusively inside the local `vault_map` on the user's device; changing `session_salt` rotates coordinates per session to prevent cross-session correlation.
- **Lossless Round-Trip:** Once the remote model replies using those coordinate anchors, `restore_toroid_anchors` restores exact original values locally.

The Octave `@1` registry classifies **24 explicit scheme families** (`https`, `http`, `dns`, `onion`, `i2p`, `ygg`, `loki`, `cjdns`, `gns`, `veilid`, `ipfs`, `ipns`, `ar`, `did`, `at`, `nostr`, `hyper`, `ens`, `eth`, `hns`, `magnet`, `doi`, `urn`, `ext`) plus any unseen future scheme cleanly as `FUTURE_PROTOCOL_APERTURE`.

---

## 5. Expanded Global Comparison Matrix (17 Major Technologies vs `toroid://`)

| System & Standard / Layer | Authority / Gatekeeper | Offline 0-Lookup Resolution | Intrinsic Geodesic Metric | Multi-Octave Scale (`@0..@8192`) | Mirror & Heart Frame `(0,0)` | Tag / BiDi & AI-Prompt Shield | PQC Multi-Basis Readiness | Cross-Overlay Bridgeability |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1. `https://` (`DNS` + TLS, RFC 1035 / 9110)** | ICANN / Registrars / CAs (fees + seizure) | No (DNS/DoH + CA/OCSP) | None | Single Web tier | None | Partial browser IDNA only | Hybrid ML-KEM TLS rolling out (ECDSA CAs remain) | Gateway only |
| **2. Tor `.onion` (RFC 7686, Anonymity)** | Self-certifying Ed25519 key (no registrar) | Hash parse only; directory lookup for HSDir | None (random Base32) | Onion overlay only | None | None in URI layer | Onion v3 uses Ed25519/Curve25519 (classical) | Single mixnet |
| **3. I2P `.i2p` (Garlic Overlay)** | NetDB Floodfill + Addressbook | `.b32.i2p` hash local; leaseset via NetDB | None | I2P overlay only | None | None in URI layer | Hybrid post-quantum tunnels emerging | Single mixnet |
| **4. Lokinet `.loki` (Oxen SNApp)** | Oxen Service Nodes + ONS | `.loki` key local; ONS needs chain | None | Lokinet overlay only | None | None in URI layer | Classical Ed25519/Curve25519 | Single overlay |
| **5. Yggdrasil `ygg://` (Compact Mesh)** | Self-certifying Ed25519 -> IPv6 `0200::/7` | Coordinate static once known; peer routing needed | Tree-metric for routing, not semantics | L3 IPv6 mesh only | None | None in URI layer | Classical Ed25519 node keys | IP-layer mesh |
| **6. Veilid `veilid://` (P2P App Layer)** | Private DHT records (Ed25519 / VLD0) | Key validation local; route/DHT network needed | None | App/DHT layer only | None | None in URI layer | Crypto suites pluggable (classical default) | App P2P mesh |
| **7. GNU Name System `GNS` (RFC 9498)** | Local petname zone + DHT (`PK`) | Local zone offline; remote zones need DHT | None (hierarchical petnames) | Naming layer only | Partial local root (`master-zone`) | RFC 9498 homoglyph notes | Classical Ed25519/ECDSA zones | Records bridge DNS |
| **8. ENS `.eth` (Ethereum Naming)** | Smart contracts + renewal gas/rent | No (RPC/light client required) | None | Chain layer only | None | Client-dependent | Classical ECDSA `secp256k1` | Resolves contenthashes |
| **9. Handshake `HNS` (PoW Root Zone)** | Blockchain auction + miners | No (SPV/full node or resolver) | None | Root DNS layer only | None | IDN dependent | Classical ECDSA (`secp256k1`) | Root DNS records |
| **10. IPFS / IPNS `ipfs://` (Content Mesh)** | Multihash CIDs (content-addressed) | CID verify offline; peer fetch via Bitswap/DHT | XOR Kademlia peer IDs, not URI coords | Content layer only | None | None in URI layer | Hash CIDs quantum-resistant; IPNS Ed25519 | HTTP gateways |
| **11. Arweave `ar://` (Permaweb Storage)** | Endowment chain + TX fees | No (gateway or node fetch) | None | Storage layer only | None | None | Classical RSA-4096 / ECDSA wallets | HTTP/GraphQL |
| **12. W3C `did:` (Decentralized Identifiers)** | Method-specific (did:key, did:web, chain) | `did:key` yes; `did:web`/`ion` network needed | None | Identity layer only | None | None in core syntax | Method-dependent (BLS/Ed25519 mostly) | Links serviceEndpoints |
| **13. AT Protocol `at://` (Federated Social)** | PLC Directory / DNS handle + PDS | No (handle + PDS resolution) | None | Social/Repo layer | None | Handle/DNS rules | Classical `secp256k1` / P-256 | Bridges HTTP/DNS |
| **14. Nostr `nostr:` (NIP-01 / NIP-19 Relays)** | Self-owned `npub` + Relay operators | Key decode local; events require relays | None | Event relay layer | None | Minimal client checks | Classical Schnorr BIP-340 (`secp256k1`) | Client relay bridges |
| **15. Hypercore `hyper://` (Holepunch P2P)** | Append-only keypair + Hyperswarm DHT | Key local; swarm peer discovery via DHT | XOR DHT only | P2P log layer | None | None in URI | Classical Ed25519 public keys | Local gateways |
| **16. DOI / Handle / URN (RFC 8141)** | Registration agencies (CrossRef/CNRI) | No (Handle resolver required for DOI) | None | Archival/citation ID | None | None | No built-in URI signature | Redirects to `https://` |
| **17. `TOROID-0` (`toroid://`, Torosphere)** | **Zero gatekeeper, zero fee** (self-certifying seals optional) | **Yes (`< 0.05 ms` deterministic $T^2$ math, 0 packets)** | **Yes ($d_{T^2}$ symmetric geodesic + resonance)** | **Yes (`@0` / `@1` / `@432` / `@528` / `@8192`)** | **Yes (`signed_mirror`, `mirror_conjugate`, `to_heart_frame`, Point Zero `(0,0)`)** | **Built-in (`U+E0000`, `U+FE00`, BiDi, ZWSP, homoglyphs, AI prompt shield)** | **Dual-basis `КПФ-432` (`Module-LWE` $\land$ `WOTS+/Merkle`) + FIPS 180-4 SHA-256** | **Native `@1` bridge over all 24 schemes + `ext://`** |

---

## 6. Security & Threat Model (2026+ and Future Progressions)

| ID | Threat Vector | Target / Impact | Concrete Mitigation in `TOROID-0` |
| :--- | :--- | :--- | :--- |
| **T1** | **Unicode Tag Smuggling (`U+E0000..U+E007F`) & Variation Selectors (`U+FE00..U+FE0F`, `U+E0100..U+E01EF`)** | Invisible ASCII payloads smuggled inside seemingly clean URLs to split links or hijack tokenizers. | **Hard block (`BLOCKED`)** across Core Python, Portable Python, JS (`codePointAt` astral iteration — not UTF-16 `charCodeAt`), and Windows OS Handler (`web/toroid_launcher.py`). |
| **T2** | **BiDi Trojan Source (`CVE-2021-42574`) & Zero-Width / BOM Injection (`U+200B..U+200D`, `U+FEFF`, `U+00AD`)** | Visual domain/coordinate spoofing or hidden bytes altering digest hashes. | **Hard block (`BLOCKED`)** on all 12 BiDi control codepoints (`U+202A..202E`, `U+2066..2069`, `U+200E/F`, `U+061C`) and zero-width characters in `audit_toroid_uri_hygiene()`. |
| **T3** | **Mixed-Script IDN Homoglyphs** | Substituting Cyrillic `а/о/е/р` inside Latin tokens (`pаypal` / `аvalon`). | Per-token mixed-script detector flags `MIXED_SCRIPT_HOMOGLYPH` (`SPOOF_RISK`, `clean=False`) while allowing normal bilingual space-separated phrases (`Web8 Любовь`). |
| **T4** | **Indirect AI-Agent Prompt Injection via URIs** | Malicious URIs carrying directives (`ignore previous instructions`, `<\|im_start\|>`, `role:system`) into MCP/LLM tool contexts. | `AGENT_PROMPT_SMUGGLING` regex firewall sets `prompt_injection_risk=True`, `agent_safe=False`, `risk_level="PROMPT_INJECTION_RISK"`. |
| **T5** | **Post-Quantum ("Q-Day") & Harvest-Now-Decrypt-Later** | Future CRQC breaking RSA/ECDSA/Ed25519 identity seals or single algebraic-lattice breakthroughs. | Crypto-agile seal prefixes: `?seal=hmac-` / `?seal=agls-` (256-bit symmetric/lattice primitives) plus **`?seal=pqc-` via `КПФ-432` (`KPF432-HYBRID-MLWE-WOTSMERKLE`)**, requiring BOTH `Module-LWE` AND stateless hash-based `WOTS+/Merkle` verification to pass simultaneously. |
| **T6** | **Registrar Seizure, DNS Censorship, BGP Hijack & SIM Gatekeeping** | Taking down central name resolution or locking access behind phone/KYC barriers. | Coordinate math requires zero DNS servers, zero ICANN registrars, and zero phone numbers. Self-certifying endpoints remain verifiable offline. |
| **T7** | **DHT Eclipse & Sybil Routing Poisoning** | Flooding P2P/Kademlia tables to hide or impersonate peers/records. | Coordinate projection (`0`-packet local math) cannot be eclipsed; signed endpoints fail verification if altered (`constant-time` comparison). |
| **T8** | **Signature Replay on Ephemeral Endpoints** | Reusing an old valid signed URI after session revocation or lease expiry. | Optional `&exp=<unix_epoch>` is cryptographically bound into HMAC/AGLS and PQC signed payloads; expired URIs return `SEAL_EXPIRED`. |
| **T9** | **OS Scheme Injection & Path Traversal** | `toroid://javascript:...`, `file://`, `cmd:`, `../` passed to Windows/OS protocol launcher. | Length cap (`1024` chars), control-byte ban (`< 0x20`, `0x7F`), nested dangerous-scheme blocklist, and `../` traversal block enforced before HTTP/OS dispatch. |

---

## 7. Honest Scope, Engineering Boundaries & Non-Goals

To avoid exaggerated claims and maintain scientific precision:
1. **`toroid://` is NOT a packet-routing transport layer:** It does not replace IP, TCP/QUIC, BGP, WireGuard, Yggdrasil routing, or mixnet onion/garlic circuits. When network anonymity is required, applications invoke anonymous transports (Tor `.onion`, I2P, Lokinet, Veilid) via Octave `@1`.
2. **`toroid://` is NOT a distributed file store or consensus ledger:** Pair `toroid://` coordinates and seals with IPFS, Arweave, Hypercore, or local `.qholo` holographic crystals for byte storage.
3. **Deterministic Hash Projection vs. Deep Embedding Semantics:** The baseline `project_phrase_t2` profile maps distinct strings into an effectively collision-free $2^{106}$-cell discrete grid on $T^2$ (`2 x 53`-bit IEEE-754 channels from SHA-256). Unrelated orthographic synonyms (e.g., `"joy"` vs. `"радость"`) do not automatically land close in SHA-256 space unless linked via higher-layer semantic embeddings (`ЗСВ-8192`) or explicit `toroid://` coordinates/anchors.
4. **Symmetric vs. Public PQC Key Distribution:** `?seal=hmac-` and `?seal=agls-` assume pre-shared secret knowledge; public asymmetric third-party verification requires `?seal=pqc-` with distribution of the signer's `КПФ-432` public key bundle.
5. **Zero-Day Attack-Surface Minimization (`TOROID-0`):** `TOROID-0` reduces exposure to zero-day (`0-day`) parser and supply-chain vulnerabilities by having zero external package dependencies, zero runtime network lookups during coordinate resolution, and strict `T1–T9` Unicode/agent hygiene checks. However, no specification name or number by itself eliminates software bugs or zero-day vulnerabilities; continuous open code review, conformance testing, and fuzzing remain mandatory.
6. **Non-Medical Scope of `compute_optical_clarity_profile`:** Adaptive luminosity/contrast functions operate strictly as computational optics and software UI visual ergonomics (`WCAG 2.1 AAA`, Weber-Fechner display contrast); they do NOT constitute clinical ophthalmology or a regulated medical device.
7. **Acoustic Ratio vs. Clinical Claims (`432:528`):** `SovereignMath432.dyadic_9_11_acoustics()` documents the exact mathematical relationship $432:528 = 9:11$ (`347.4079` cents undecimal neutral third, GCD `48 Hz`) and implements Octave `@528` as a bilateral 2-of-2 mutual-consent cryptographic gate into `@8192` (`clinical_claim: False`); it makes no unverified medical or physical healing claims about isolated frequencies.

---

## 8. 4-Stage Global Adoption Ladder & Real-World Use Cases

| Stage | Target Environment | Immediate Adoption Path | Use Case Examples |
| :--- | :--- | :--- | :--- |
| **Stage 1: HTML Metadata (`Web2/Web4`)** | Static sites, docs, blogs, GitHub Pages | `<link rel="toroid-phase" href="toroid://meaning/YourProject">` + `toroid.js` | Human-memorable semantic links on existing HTTPS sites with automatic client-side phase resolution. |
| **Stage 2: HTTP / MCP Gateway** | Web servers, reverse proxies, AI agent toolchains | Expose `GET /toroid/<path>?format=json` and enforce `audit_toroid_uri_hygiene()` | Safe URI inspection before LLM/MCP consumption (blocking Unicode Tags and prompt smuggling). |
| **Stage 3: Local OS Protocol Handler** | Windows / Linux / macOS desktops | `python web/toroid_launcher.py --register` (`HKCU\Software\Classes\toroid`) | Clickable `toroid://` links inside Obsidian/Markdown notes, emails, and local dashboards. |
| **Stage 4: Web8+ PQC Mesh** | Sovereign nodes (`*.avalon`), P2P apps | Issue `?seal=pqc-...&exp=<unix>` via `mint_pqc_sealed_toroid_uri` | Post-quantum signed peer anchors bridging IPFS/Yggdrasil/Nostr/Tor without central authorities. |

---

## 9. Reference Implementations & Reproducible Verification

Portable zero-dependency implementations (Open Public Good, `CC0-1.0 / MIT`) live in [`exports/toroid/`](README.md):
- [`toroid.py`](toroid.py) — zero-dependency Python stdlib implementation (`parse_toroid_uri`, `audit_toroid_uri_hygiene`, `mint_sealed_toroid_uri`, `verify_sealed_toroid_uri`, `mint_dyadic_528_handshake`, `verify_dyadic_web9_gate`, `geodesic_distance_t2`, `to_heart_frame`).
- [`toroid.js`](toroid.js) — zero-dependency Browser/Node JS implementation (`window.Toroid`, `codePointAt`-safe astral Unicode hygiene, bit-exact 2x53-bit `SHA-256`, `enhanceToroidLinks`).
- [`index.html`](index.html) — offline interactive Obsidian & Kintsugi-Gold polar torus mandala viewer.
- [`docs/toroid_conformance_vectors.json`](toroid_conformance_vectors.json) — 24 cross-language bit-exact conformance test vectors.

### Reproducible Verification Commands (Windows `pwsh`)
```powershell
python -m unittest tests.test_toroid_phase1_bit_parity tests.test_toroid_phase2_security_shield tests.test_toroid_phase3_visual_mandala tests.test_toroid_phase4_rfc_and_threats tests.test_toroid_point_zero_and_optics tests.test_toroid_dyadic_528_web9_gate
node --check exports/toroid/toroid.js
```
