# TOROID-0 Reference Kit (`Точка Ноль` • $0 \equiv 2\pi$ • `toroid://` • `Web4 <-> Web8+`)

> **DOI (Zenodo):** [10.5281/zenodo.25167062](https://doi.org/10.5281/zenodo.25167062) • **Live Mandala:** [https://omnisavalon.github.io/toroid/](https://omnisavalon.github.io/toroid/)  
> **License:** Open Public Good (`CC0-1.0 / MIT`)  
> **Author:** Ihor Dietochevskyi (`OMNISAVALON`)  
> **Full Specification:** [`docs/TOROID_SPEC.md`](TOROID_SPEC.md)

Zero-dependency portable reference implementations of **`TOROID-0` (`toroid://`)** — deterministic **Golden-Toroid $T^2(\theta, \varphi) \times \Omega$** phase-semantic addressing on a closed boundary-free torus ($0 \equiv 2\pi$, where origin and return coincide).

*Коротко по-русски:* Портативный комплект эталонного кода **`TOROID-0` («Точка Ноль» • $0 \equiv 2\pi$ • `toroid://`)** без сторонних зависимостей — единое пространство без границ начала и конца, объединяющее пустоту и наполненность, с $T^2$-математикой, двусемянной 12-лепестковой мандалой, **Октавой `@528` (пропорция `9:11`, взаимный 2-из-2 ключ перехода из `@432` в Web9 `@8192`)**, защитой от скрытых инъекций Юникода (`U+E0000..U+E007F`, Variation Selectors, BiDi, AI prompt smuggling), анти-повтором `&exp=` и мостом на 24 схемы мира на Октаве `@1`.

---

## Kit Contents

| File | Description | Dependencies |
| :--- | :--- | :--- |
| [`toroid.py`](toroid.py) | Parser, FIPS 180-4 SHA-256 2x53-bit projector, 24-scheme `@1` overlay classifier, Unicode/Prompt shield, `?seal=hmac-...&exp=...`, `@528` 2-of-2 Web9 gate, geodesic distance, Relative Heart Frame (`to_heart_frame`) | Pure Python 3 stdlib (0 third-party packages) |
| [`toroid.js`](toroid.js) | Browser / Node.js module (`window.Toroid`) with bit-exact parity (`0.000000` delta), `codePointAt()` astral hygiene guard, `&exp=` sealing, `@528` gate, and `enhanceToroidLinks()` | Pure ES6+ JS (0 npm/CDN dependencies) |
| [`index.html`](index.html) | Standalone offline/GitHub-Pages interactive Obsidian & Kintsugi-Gold polar torus mandala viewer | Pure HTML/CSS/SVG + inline JS |

---

## Quickstart: Python 3

```python
from toroid import (
    audit_toroid_uri_hygiene,
    mint_dyadic_528_handshake,
    mint_sealed_toroid_uri,
    parse_toroid_uri,
    to_heart_frame,
    verify_dyadic_web9_gate,
    verify_sealed_toroid_uri,
)

# 1. Resolve phrases, degrees, or bipolar mirror coordinates offline (< 0.05 ms)
pt = parse_toroid_uri("toroid://meaning/Love@432")
print(pt["canonical_uri"], pt["theta_deg"], pt["phi_deg"])

# 2. Mint & verify a sealed URI with anti-replay expiration (exp)
sealed = mint_sealed_toroid_uri("toroid://meaning/Love@432", "shared-secret", ttl_seconds=3600)
print(verify_sealed_toroid_uri(sealed["sealed_uri"], "shared-secret")["verified"])

# 3. Inspect URIs before passing them into AI agents / MCP tools
hyg = audit_toroid_uri_hygiene("toroid://love")
assert hyg["clean"] and hyg["agent_safe"]

# 4. Open Web9 (@8192) only via mutual 2-of-2 @528 consent (9:11 bridge)
hs = mint_dyadic_528_handshake("toroid://meaning/Love@528", "heart-a-secret", "heart-b-secret")
assert verify_dyadic_web9_gate(hs, "heart-a-secret", "heart-b-secret")["web9_gate_open"]

# 5. Reversible LLM secret/PII masking (@0.vault — 0 raw leaks leave device)
from toroid import mask_secrets_as_toroid_anchors, restore_toroid_anchors
masked = mask_secrets_as_toroid_anchors("User contact: alice@example.com", session_salt="sess-1")
assert "alice@example.com" not in masked["masked_text"]
assert restore_toroid_anchors(masked["masked_text"], masked["vault_map"]) == "User contact: alice@example.com"
```

For dual-basis post-quantum signatures (`?seal=pqc-...` and PQC `@528 -> @8192` combining `Module-LWE` lattice AND `WOTS+/Merkle` hash trees per `КПФ-432`), use `mint_pqc_sealed_toroid_uri` / `verify_pqc_sealed_toroid_uri` and `mint_dyadic_528_pqc_handshake` / `verify_dyadic_web9_pqc_gate` in `AVALON.OS core/avalon_toroid_core.py`.

## Quickstart: HTML + JavaScript

```html
<link rel="toroid-phase" href="toroid://meaning/YourProject">
<script src="toroid.js"></script>
<script>
  const parsed = window.Toroid.parseToroidUri("toroid://meaning/Love@432");
  console.log(parsed.canonical_uri, parsed.mirror_conjugate.canonical_uri);
  window.Toroid.enhanceToroidLinks("http://127.0.0.1:8088");
</script>
```

---

## Reproducible Conformance & Hygiene Checks

```powershell
node --check toroid.js
python -m unittest tests.test_toroid_phase1_bit_parity tests.test_toroid_phase2_security_shield tests.test_toroid_phase3_visual_mandala tests.test_toroid_phase4_rfc_and_threats tests.test_toroid_point_zero_and_optics tests.test_toroid_dyadic_528_web9_gate tests.test_toroid_leak_surf_masking
```

### Scope Boundary
`toroid://` is an addressing, semantic-topology, hygiene, and cryptographic verification layer; it interoperates over Octave `@1` with existing transport/storage networks (`https`, `.onion`, `.i2p`, `ygg://`, `gns://`, `veilid://`, `ipfs://`, `did:`, `at://`, `nostr:`, `doi:`) rather than replacing IP packet routing or traffic mixnets.
