# PQCC — landing page

A static site with no build step or dependencies. Open it as `index.html` or serve it locally.

## Run

```powershell
python -m http.server 4173 --directory site
```

Then open `http://127.0.0.1:4173/`.

## Structure

```text
site/
  index.html              landing page markup and content
  vault.html              integrated Vault console (deposits, requests, quorum signing, recovery, ERC-1271)
  airgap.html             offline air-gapped signer (digest audit, animated Base45 QR & JSON fallback)
  boundaries.html         standalone Protection Boundaries & legal disclosure page (8.5)
  css/styles.css          shared design tokens and landing layout
  css/vault.css           vault console styles extending styles.css
  js/main.js              landing animations, menu, accordions, form
  js/eth.js               zero-dependency Keccak-256, ABI codec, and PqVault digest helpers
  js/qr.js                zero-dependency ISO 18004 QR encoder, Base45 RFC 9285, and PQCC1 frame assembler
  js/wasm-signer.js       volatile-seed ML-DSA WASM wrapper (pq_zeroize after every call) and quorum JSON bundles
  js/rpc.js               dual EVM JSON-RPC / EIP-1193 client and local WASM sandbox simulator
  js/vault-app.js         vault console controller
  js/airgap-app.js        offline signer controller (zero outbound network after WASM load)
  wasm/pqcc_wallet.wasm   compiled FIPS 204 ML-DSA signer module shared with verifier/core
  tests/verify.mjs        Node verification suite (`node site/tests/verify.mjs`)
  tests/verify-qr.mjs     QR protocol & §8 #16 offline architectural test suite (`node site/tests/verify-qr.mjs`)
  images/                 source photography supplied by the client
  assets/
    pqcc-hero.webp        supplied hero reference, optimised
    seam.webp             production image 02
    vault-chamber.webp    production image 05
    vault-chamber-mobile.webp  mobile crop of image 05
    signing-device.webp   production image 08
    placeholder-*.svg     remaining placeholders
    icon.svg              brand mark
    grain.png             film grain
  preview/                screenshots
```

## What works

- `index.html`: responsive from 360 to 1920+ px, reveal animations, parallax, ticker, hover states, mobile menu with scroll lock, product/FAQ accordions, demo early-access form with validation, and navigation to `vault.html`;
- `vault.html`: zero-build interactive Vault console matching the landing design system, with:
  - local `ML-DSA-44/65/87` key derivation and deterministic digest signing via `pqcc_wallet.wasm` (`pq_zeroize()` enforced, no seed storage or console logging);
  - dual backend: Local WASM Sandbox Simulator (real ML-DSA cryptography, 48h/7d timelock clock jumps) and Live JSON-RPC + EIP-1193 (`window.ethereum`) EOA gas payer for Arbitrum One / Arbitrum Sepolia / Nitro devnode;
  - deposits (`ETH` and allowlisted `ERC-20`), `PqPolicy` tx/24h/30d tracking, withdrawal requests with pre-sign anti-phishing verification (`requestDigest`), portable `pqcc/quorum-bundle/v1` multi-signer JSON collection, guardian cancellation/expiry, 7-day guardian recovery & owner veto, fee claim (`PqFee`), and Safe/ERC-1271 (`0x1626ba7e` / `0x20c13b0b`) verification;
- `airgap.html`: zero-network offline signing surface (`pqcc/qr/v1`) emitting compact V9 `PQCCREQ1` / multi-frame Base45 `PQCC1` animated QR streams alongside removable-media `.json` fallback (`docs/reports/airgap-qr.md`);
- `boundaries.html`: dedicated Protection Boundaries page detailing covered authorization primitives vs classical Ethereum/Arbitrum L1/L2 settlement exclusions prior to counsel review (`8.5`).
- `prefers-reduced-motion` disables animation.

## Replacing a placeholder

1. Put the WebP in `assets/`, for example `lattice.webp`.
2. Replace the matching `src="assets/placeholder-lattice.svg"` in `index.html`.
3. Update `width`, `height`, and `alt`.
4. Change the caption from “Placeholder / …” to “Photography / …”.

Images 02, 05, and 08 are already replaced with production photography. The hero uses the supplied reference image. The lattice in the product block, the signature field, and the closing background remain placeholders.

## Legal frame

The copy deliberately avoids yield promises, a token, a presale, or an airdrop, and states that post-quantum protection covers withdrawal authorization only — not settlement, the bridge, the sequencer, or Ethereum L1. Preserve that distinction when editing.
