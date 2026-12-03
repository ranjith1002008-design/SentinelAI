#!/usr/bin/env python3
"""Generate placeholder assets with only the standard library.

Creates assets/logo.png, assets/banner.png and reports/sample_report.pdf.
"""
from __future__ import annotations

import struct
import zlib
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT / "assets"
REPORTS_DIR = ROOT / "reports"

Pixel = tuple[int, int, int]


# ----------------------------------------------------------------------- PNG
def _chunk(tag: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)


def write_png(path: Path, width: int, height: int, pixel: Callable[[int, int], Pixel]) -> None:
    raw = bytearray()
    for y in range(height):
        raw.append(0)  # filter type: none
        for x in range(width):
            raw.extend(pixel(x, y))
    png = (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + _chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + _chunk(b"IEND", b"")
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(png)


def _mix(a: Pixel, b: Pixel, t: float) -> Pixel:
    t = max(0.0, min(1.0, t))
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))  # type: ignore[return-value]


def banner_pixel(width: int, height: int) -> Callable[[int, int], Pixel]:
    dark, violet, cyan, magenta = (11, 14, 20), (70, 20, 110), (0, 245, 255), (255, 43, 214)

    def pixel(x: int, y: int) -> Pixel:
        color = _mix(dark, violet, x / width)
        if x % 40 == 0 or y % 40 == 0:
            color = _mix(color, cyan, 0.18)
        if abs(y - height // 2) <= 1:
            color = _mix(color, magenta, 0.85)
        return color

    return pixel


def logo_pixel(size: int) -> Callable[[int, int], Pixel]:
    dark, violet, cyan = (11, 14, 20), (90, 30, 140), (0, 245, 255)
    centre, radius = size / 2, size * 0.39

    def pixel(x: int, y: int) -> Pixel:
        distance = ((x - centre) ** 2 + (y - centre) ** 2) ** 0.5
        if abs(distance - radius) < size * 0.012:
            return cyan
        if distance < radius:
            return _mix(violet, dark, distance / radius)
        return dark

    return pixel


# ----------------------------------------------------------------------- PDF
def build_pdf(lines: list[str]) -> bytes:
    """Build a minimal, valid single-page PDF (with a correct xref table)."""

    def esc(text: str) -> str:
        return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    content = "BT /F1 16 Tf 72 720 Td 22 TL\n" + "\n".join(f"({esc(line)}) Tj T*" for line in lines) + "\nET"
    stream = content.encode("latin-1", "replace")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
    xref_start = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode() + b"0000000000 65535 f \n"
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_start}\n%%EOF\n".encode()
    )
    return bytes(out)


def main() -> None:
    write_png(ASSETS_DIR / "banner.png", 1280, 320, banner_pixel(1280, 320))
    write_png(ASSETS_DIR / "logo.png", 512, 512, logo_pixel(512))
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (REPORTS_DIR / "sample_report.pdf").write_bytes(
        build_pdf(
            [
                "SentinelAI Security Report (sample)",
                "Multi-Agent AI for IoT Security and Automation",
                "",
                "8 devices assessed, 21 findings, risk score 67/100 (High).",
                "See reports/sample_report.md for the full report.",
            ]
        )
    )
    print(f"Assets written to {ASSETS_DIR} and {REPORTS_DIR}")


if __name__ == "__main__":
    main()
