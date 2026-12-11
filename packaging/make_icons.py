#!/usr/bin/env python3
"""Generate deterministic Retype app icons (.png, .ico, .icns) with zero external deps.

Renders the dark rounded-square Retype mark with crisp anti-aliased bidirectional
arrows (⇄), matching site/favicon.svg and the native tray icon.
"""

from __future__ import annotations

import math
import struct
import sys
import zlib
from pathlib import Path
from typing import Dict, Iterable, Tuple


def _dist_seg(px: float, py: float, x1: float, y1: float, x2: float, y2: float) -> float:
    dx, dy = x2 - x1, y2 - y1
    l2 = dx * dx + dy * dy
    if l2 == 0.0:
        return math.hypot(px - x1, py - y1)
    t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / l2))
    return math.hypot(px - (x1 + t * dx), py - (y1 + t * dy))


def _render_rgba(size: int) -> bytes:
    """Render an anti-aliased RGBA icon at size x size pixels."""
    buf = bytearray(size * size * 4)
    # 2x2 supersampling for crisp edges at every resolution
    inv_s = 1.0 / size
    bg_r, bg_g, bg_b = 14, 14, 16
    fg_r, fg_g, fg_b = 248, 250, 252
    accent_r, accent_g, accent_b = 52, 211, 153  # subtle emerald accent on bottom arrow
    corner = 0.22
    pad = 0.06
    half_box = 0.5 - pad - corner
    stroke = 0.044

    top_segs = (
        (0.24, 0.36, 0.75, 0.36),
        (0.61, 0.24, 0.75, 0.36),
        (0.61, 0.48, 0.75, 0.36),
    )
    bot_segs = (
        (0.25, 0.64, 0.76, 0.64),
        (0.39, 0.52, 0.25, 0.64),
        (0.39, 0.76, 0.25, 0.64),
    )

    for y in range(size):
        row_off = y * size * 4
        for x in range(size):
            r_acc = g_acc = b_acc = a_acc = 0.0
            for sy in (0.25, 0.75):
                ny = (y + sy) * inv_s
                for sx in (0.25, 0.75):
                    nx = (x + sx) * inv_s
                    # Rounded square SDF
                    qx = abs(nx - 0.5) - half_box
                    qy = abs(ny - 0.5) - half_box
                    d_bg = math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - corner
                    if d_bg <= 0.0:
                        a_acc += 1.0
                        d_top = min(_dist_seg(nx, ny, *seg) for seg in top_segs)
                        d_bot = min(_dist_seg(nx, ny, *seg) for seg in bot_segs)
                        if d_top <= stroke:
                            r_acc += fg_r
                            g_acc += fg_g
                            b_acc += fg_b
                        elif d_bot <= stroke:
                            r_acc += accent_r
                            g_acc += accent_g
                            b_acc += accent_b
                        else:
                            r_acc += bg_r
                            g_acc += bg_g
                            b_acc += bg_b
            idx = row_off + x * 4
            if a_acc > 0.0:
                buf[idx] = int(r_acc / a_acc)
                buf[idx + 1] = int(g_acc / a_acc)
                buf[idx + 2] = int(b_acc / a_acc)
                buf[idx + 3] = int(round(255.0 * a_acc / 4.0))
    return bytes(buf)


def _encode_png(size: int, rgba: bytes) -> bytes:
    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    stride = size * 4
    raw = bytearray()
    for y in range(size):
        raw.append(0)  # filter type 0 (None)
        raw.extend(rgba[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(bytes(raw), level=9))
        + _chunk(b"IEND", b"")
    )


def _encode_ico(png_by_size: Dict[int, bytes], sizes: Iterable[int]) -> bytes:
    entries = [(sz, png_by_size[sz]) for sz in sizes]
    header = struct.pack("<HHH", 0, 1, len(entries))
    offset = 6 + 16 * len(entries)
    dir_parts = []
    img_parts = []
    for sz, png_bytes in entries:
        dim = 0 if sz >= 256 else sz
        dir_parts.append(
            struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png_bytes), offset)
        )
        img_parts.append(png_bytes)
        offset += len(png_bytes)
    return header + b"".join(dir_parts) + b"".join(img_parts)


def _encode_icns(png_by_size: Dict[int, bytes]) -> bytes:
    # Modern macOS ICNS supports PNG payloads directly via ic07/ic08/ic09/ic10.
    chunks: list[Tuple[bytes, bytes]] = [
        (b"ic07", png_by_size[128]),
        (b"ic08", png_by_size[256]),
        (b"ic09", png_by_size[512]),
    ]
    body = b"".join(
        tag + struct.pack(">I", len(data) + 8) + data for tag, data in chunks
    )
    return b"icns" + struct.pack(">I", len(body) + 8) + body


def generate_icons(out_dir: Path) -> Dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    sizes = (16, 32, 48, 64, 128, 256, 512)
    png_by_size = {sz: _encode_png(sz, _render_rgba(sz)) for sz in sizes}

    outputs: Dict[str, Path] = {}
    for sz in (128, 256, 512):
        p = out_dir / f"retype-{sz}.png"
        p.write_bytes(png_by_size[sz])
        outputs[f"png_{sz}"] = p

    ico_path = out_dir / "retype.ico"
    ico_path.write_bytes(_encode_ico(png_by_size, (16, 32, 48, 64, 256)))
    outputs["ico"] = ico_path

    icns_path = out_dir / "retype.icns"
    icns_path.write_bytes(_encode_icns(png_by_size))
    outputs["icns"] = icns_path
    return outputs


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    out_dir = Path(args[0]) if args else Path("build/icons")
    outputs = generate_icons(out_dir)
    for name, path in outputs.items():
        print(f"Generated {name}: {path} ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
