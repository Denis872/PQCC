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
  index.html              markup and content
  css/styles.css          visual system
  js/main.js              animations, menu, accordions, form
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

- responsive from 360 to 1920+ px;
- reveal animations, parallax, ticker, hover states;
- mobile menu with scroll lock;
- product and FAQ accordions;
- demo early-access form with validation (nothing is sent);
- `prefers-reduced-motion` disables animation.

## Replacing a placeholder

1. Put the WebP in `assets/`, for example `lattice.webp`.
2. Replace the matching `src="assets/placeholder-lattice.svg"` in `index.html`.
3. Update `width`, `height`, and `alt`.
4. Change the caption from “Placeholder / …” to “Photography / …”.

Images 02, 05, and 08 are already replaced with production photography. The hero uses the supplied reference image. The lattice in the product block, the signature field, and the closing background remain placeholders.

## Legal frame

The copy deliberately avoids yield promises, a token, a presale, or an airdrop, and states that post-quantum protection covers withdrawal authorization only — not settlement, the bridge, the sequencer, or Ethereum L1. Preserve that distinction when editing.
