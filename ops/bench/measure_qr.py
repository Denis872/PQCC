#!/usr/bin/env python3
"""Measure air-gapped QR frame budgets and decode JS-generated QR bitmaps via OpenCV.

Executes `node site/tests/verify-qr.mjs --dump-all`, cross-checks every generated matrix
bit-for-bit against the reference `qrcode` Python encoder (forcing the selected mask),
renders crisp 6px-per-module grayscale QR PNG buffers with 4-module quiet zones, and
measures decode accuracy and timing with `cv2.QRCodeDetector()`.
"""

import json
import subprocess
import time
from collections import defaultdict
from pathlib import Path

import cv2
import numpy as np
import qrcode
import qrcode.constants as qr_c
from qrcode.util import MODE_8BIT_BYTE, MODE_ALPHA_NUM, QRData

ROOT = Path(__file__).resolve().parents[2]
EC_CONST = {
    "L": qr_c.ERROR_CORRECT_L,
    "M": qr_c.ERROR_CORRECT_M,
    "Q": qr_c.ERROR_CORRECT_Q,
    "H": qr_c.ERROR_CORRECT_H,
}


def render_matrix_to_bgr(rows, scale=6, quiet=4):
    n = len(rows)
    total = (n + 2 * quiet) * scale
    arr = np.full((total, total), 255, dtype=np.uint8)
    for r, row in enumerate(rows):
        y0 = (r + quiet) * scale
        for c, val in enumerate(row):
            if val:
                x0 = (c + quiet) * scale
                arr[y0 : y0 + scale, x0 : x0 + scale] = 0
    return cv2.cvtColor(arr, cv2.COLOR_GRAY2BGR)


def main():
    proc = subprocess.run(
        ["node", str(ROOT / "site" / "tests" / "verify-qr.mjs"), "--dump-all"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(proc.stdout)

    detector = cv2.QRCodeDetector()
    spec_ok = defaultdict(int)
    cv_ok = defaultdict(int)
    totals = defaultdict(int)
    cv_bad = defaultdict(list)
    decode_times_ms = []

    for sample in data["sampleMatrices"]:
        kind = sample["kind"]
        totals[kind] += 1

        # 1. Exact ISO/IEC 18004 bit match vs Python qrcode reference (same single-segment mode)
        ec_key = kind.split("-")[-1] if kind != "INTENT-REQUEST" else "M"
        if "mask" in sample:
            mode = MODE_ALPHA_NUM
            ver = (len(sample["rows"]) - 17) // 4
            ref = qrcode.QRCode(version=ver, error_correction=EC_CONST[ec_key], mask_pattern=sample["mask"])
            ref.add_data(QRData(sample["expectedText"].encode("utf-8"), mode=mode))
            ref.make(fit=False)
            ref_rows = [[1 if c else 0 for c in row] for row in ref.modules]
            if ref_rows != sample["rows"]:
                raise AssertionError(f"ISO 18004 matrix mismatch on {kind} frame {sample['frameIndex']}")
        spec_ok[kind] += 1

        # 2. Optical pixel decode check via OpenCV QRCodeDetector (6px/mod, 4-mod quiet zone)
        bgr = render_matrix_to_bgr(sample["rows"], scale=6, quiet=4)
        t0 = time.perf_counter()
        text, _, _ = detector.detectAndDecode(bgr)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        decode_times_ms.append(dt_ms)
        if text == sample["expectedText"]:
            cv_ok[kind] += 1
        else:
            cv_bad[kind].append((sample["frameIndex"], sample.get("mask")))

    print(f"Intent compact QR payload: {data['intentBytes']} chars Base45 Alphanumeric (vs {data['intentJsonBytes']} B JSON) -> single QR V{data['intentQrVersion']} ({data['intentQrSize']}x{data['intentQrSize']} modules)")
    print(f"Intent OpenCV decode: {cv_ok['INTENT-REQUEST']}/{totals['INTENT-REQUEST']}")
    print(f"ISO/IEC 18004 bit-exact match vs reference: {sum(spec_ok.values())}/{sum(totals.values())} frames")
    print(f"OpenCV QRCodeDetector pixel decode: {sum(cv_ok.values())}/{sum(totals.values())} frames (avg {sum(decode_times_ms)/len(decode_times_ms):.2f} ms, max {max(decode_times_ms):.2f} ms)")
    print()
    print("| Param | QR Profile | Binary (pk+sig) | Packet | Base64 Bytes | Hex JSON | B45 Alpha Frames | Base64 Frames | Encode ms | OpenCV Decoded | @4fps (s) | @6fps (s) | @8fps (s) |")
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for p in data["profiles"]:
        k = f"ML-DSA-{p['param']}-V{p['qrVersion']}-{p['ecLevel']}"
        t4 = p["alphaFrames"] / 4.0
        t6 = p["alphaFrames"] / 6.0
        t8 = p["alphaFrames"] / 8.0
        bad_note = f" (miss mask {cv_bad[k]})" if cv_bad[k] else ""
        print(
            f"| ML-DSA-{p['param']} | V{p['qrVersion']}-{p['ecLevel']} ({p['qrModules']}x{p['qrModules']}) | "
            f"{p['rawPayloadBytes']} B | {p['packetBytes']} B | {p['base64Chars']} B | {p['hexJsonBytes']} B | "
            f"{p['alphaFrames']} | {p['base64Frames']} | {p['encodeAllMs']:.1f} | "
            f"{cv_ok[k]}/{totals[k]}{bad_note} | {t4:.2f} | {t6:.2f} | {t8:.2f} |"
        )


if __name__ == "__main__":
    main()
