"""Generate multi-size branding/icon.ico and branding/icon.svg (03D Ultra-Bold Squared design) using Python stdlib only."""
import math
import struct
import zlib
from pathlib import Path

# Core 03D geometry & central diamond constants
BADGE_HALF = 0.89
BADGE_R = 0.078
BORDER_PX = 5.5
X_OUTER = 0.74
Y_RAIL = 0.55
HALF_W = 0.096
INNER_GAP = 0.035
OUTER_CHAMFER = 0.22
GAP_W = 0.038

ORIG_DX_DIA = 0.32
ORIG_DY_DIA = 0.28
ORIG_DIA_NORM = 1.0 / math.hypot(1.0 / ORIG_DX_DIA, 1.0 / ORIG_DY_DIA)
ORIG_INSET = 0.058 + 0.040
ORIG_JEWEL_NORMAL_R = ORIG_DIA_NORM - ORIG_INSET


def clamp01(v: float) -> float:
    return 0.0 if v <= 0.0 else (1.0 if v >= 1.0 else v)


def smoothstep(e0: float, e1: float, x: float) -> float:
    t = clamp01((x - e0) / (e1 - e0))
    return t * t * (3.0 - 2.0 * t)


def lerp_rgb(
    c1: tuple[float, float, float],
    c2: tuple[float, float, float],
    t: float,
) -> tuple[float, float, float]:
    t = clamp01(t)
    return (
        c1[0] + (c2[0] - c1[0]) * t,
        c1[1] + (c2[1] - c1[1]) * t,
        c1[2] + (c2[2] - c1[2]) * t,
    )


def blend_over(
    dst: tuple[float, float, float, float],
    src_rgb: tuple[float, float, float],
    src_a: float,
) -> tuple[float, float, float, float]:
    sa = clamp01(src_a)
    if sa <= 0.0:
        return dst
    dr, dg, db, da = dst
    out_a = sa + da * (1.0 - sa)
    if out_a <= 1e-6:
        return (0.0, 0.0, 0.0, 0.0)
    inv = 1.0 - sa
    r = (src_rgb[0] * sa + dr * da * inv) / out_a
    g = (src_rgb[1] * sa + dg * da * inv) / out_a
    b = (src_rgb[2] * sa + db * da * inv) / out_a
    return (r, g, b, out_a)


def squircle_sdf(nx: float, ny: float, half_ext: float, corner_r: float) -> float:
    qx = abs(nx) - (half_ext - corner_r)
    qy = abs(ny) - (half_ext - corner_r)
    ox = qx if qx > 0.0 else 0.0
    oy = qy if qy > 0.0 else 0.0
    outside = math.hypot(ox, oy)
    inside = min(max(qx, qy), 0.0)
    return outside + inside - corner_r


def miter_point(
    p: tuple[float, float],
    n1: tuple[float, float],
    n2: tuple[float, float],
    offset: float,
) -> tuple[float, float]:
    dot = n1[0] * n2[0] + n1[1] * n2[1]
    scale = offset / max(1.0 + dot, 0.15)
    return (p[0] + (n1[0] + n2[0]) * scale, p[1] + (n1[1] + n2[1]) * scale)


def lerp_pt(
    a: tuple[float, float], b: tuple[float, float], t: float
) -> tuple[float, float]:
    return (a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t)


def build_ribbon_polygons() -> tuple[list[tuple[float, float]], list[tuple[float, float]], float, float]:
    scale_k = (ORIG_JEWEL_NORMAL_R + INNER_GAP + HALF_W) / ORIG_DIA_NORM
    dx_dia = ORIG_DX_DIA * scale_k
    dy_dia = ORIG_DY_DIA * scale_k

    x_knee = dx_dia * (1.0 - Y_RAIL / dy_dia)
    p0 = (-X_OUTER, -Y_RAIL)
    p1 = (x_knee, -Y_RAIL)
    p2 = (dx_dia, 0.0)
    p3 = (x_knee, Y_RAIL)
    p4 = (-X_OUTER, Y_RAIL)

    diag_len = math.hypot(dx_dia, dy_dia)
    n0 = (0.0, -1.0)
    n1 = (dy_dia / diag_len, -dx_dia / diag_len)
    n2 = (dy_dia / diag_len, dx_dia / diag_len)
    n3 = (0.0, 1.0)

    def corner_pts(
        p: tuple[float, float],
        na: tuple[float, float],
        nb: tuple[float, float],
        side: float,
        is_convex_outer: bool,
    ) -> list[tuple[float, float]]:
        m = miter_point(p, na, nb, side * HALF_W)
        if is_convex_outer and OUTER_CHAMFER > 1e-4:
            pa = (p[0] + na[0] * side * HALF_W, p[1] + na[1] * side * HALF_W)
            pb = (p[0] + nb[0] * side * HALF_W, p[1] + nb[1] * side * HALF_W)
            keep = 1.0 - OUTER_CHAMFER
            return [lerp_pt(pa, m, keep), lerp_pt(pb, m, keep)]
        return [m]

    poly_l: list[tuple[float, float]] = []
    poly_l.append((p0[0] + n0[0] * HALF_W, p0[1] + n0[1] * HALF_W))
    poly_l.extend(corner_pts(p1, n0, n1, +1.0, True))
    poly_l.extend(corner_pts(p2, n1, n2, +1.0, True))
    poly_l.extend(corner_pts(p3, n2, n3, +1.0, True))
    poly_l.append((p4[0] + n3[0] * HALF_W, p4[1] + n3[1] * HALF_W))

    poly_l.append((p4[0] - n3[0] * HALF_W, p4[1] - n3[1] * HALF_W))
    poly_l.extend(corner_pts(p3, n3, n2, -1.0, False))
    poly_l.extend(corner_pts(p2, n2, n1, -1.0, False))
    poly_l.extend(corner_pts(p1, n1, n0, -1.0, False))
    poly_l.append((p0[0] - n0[0] * HALF_W, p0[1] - n0[1] * HALF_W))

    poly_r = [(-x, y) for (x, y) in poly_l]
    return poly_l, poly_r, dx_dia, dy_dia


def precompute_poly_edges(poly: list[tuple[float, float]]):
    edges = []
    n = len(poly)
    for i in range(n):
        ax, ay = poly[i]
        bx, by = poly[(i + 1) % n]
        ex = bx - ax
        ey = by - ay
        l2 = ex * ex + ey * ey
        if l2 > 1e-12:
            inv_ey = (1.0 / ey) if abs(ey) > 1e-12 else 0.0
            edges.append((ax, ay, bx, by, ex, ey, 1.0 / l2, inv_ey))
    return edges


def sd_polygon(px: float, py: float, edges) -> float:
    d2 = 1e9
    inside = False
    sqrt = math.sqrt
    for ax, ay, bx, by, ex, ey, inv_l2, inv_ey in edges:
        wx = px - ax
        wy = py - ay
        t = (wx * ex + wy * ey) * inv_l2
        if t < 0.0:
            t = 0.0
        elif t > 1.0:
            t = 1.0
        dx = wx - ex * t
        dy = wy - ey * t
        dist2 = dx * dx + dy * dy
        if dist2 < d2:
            d2 = dist2
        if (ay > py) != (by > py):
            if px < ax + (py - ay) * ex * inv_ey:
                inside = not inside
    d = sqrt(d2)
    return -d if inside else d


def render_master(size: int = 512) -> tuple[bytes, list[tuple[float, float]], list[tuple[float, float]]]:
    poly_l, poly_r, _, dy_dia = build_ribbon_polygons()
    edges_l = precompute_poly_edges(poly_l)
    edges_r = precompute_poly_edges(poly_r)

    buf = bytearray(size * size * 4)
    inv_half = 2.0 / size
    px_unit = 2.0 / size
    aa = px_unit * 0.85
    bbox_x = X_OUTER + HALF_W * 2.2
    bbox_y = Y_RAIL + HALF_W * 2.2

    for py_i in range(size):
        ny = (py_i + 0.5) * inv_half - 1.0
        t_vert = (ny + 1.0) * 0.5
        row_off = py_i * size * 4

        for px_i in range(size):
            nx = (px_i + 0.5) * inv_half - 1.0
            pixel: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0)

            d_bg = squircle_sdf(nx, ny, BADGE_HALF, BADGE_R)
            if d_bg < aa:
                bg_a = clamp01(0.5 - d_bg / (2.0 * aa))
                bg_rgb = lerp_rgb((17.0, 30.0, 56.0), (9.0, 17.0, 34.0), t_vert)
                radial = clamp01(1.0 - math.hypot(nx, ny) * 0.95) * 0.18
                bg_rgb = lerp_rgb(bg_rgb, (30.0, 64.0, 124.0), radial)

                rim_w = px_unit * BORDER_PX
                if -rim_w < d_bg < 0.0:
                    rim_t = clamp01(1.0 - abs(d_bg + rim_w * 0.5) / (rim_w * 0.5)) * 0.55
                    rim_col = lerp_rgb((86.0, 204.0, 242.0), (37.0, 99.0, 235.0), t_vert)
                    bg_rgb = lerp_rgb(bg_rgb, rim_col, rim_t)
                pixel = (bg_rgb[0], bg_rgb[1], bg_rgb[2], bg_a)

            if abs(nx) < ORIG_DX_DIA and abs(ny) < ORIG_DY_DIA:
                d_dia = (
                    abs(nx) / ORIG_DX_DIA + abs(ny) / ORIG_DY_DIA - 1.0
                ) * ORIG_DIA_NORM + ORIG_INSET
                if d_dia < aa:
                    core_a = clamp01(0.5 - d_dia / (2.0 * aa))
                    ct = clamp01((nx + ny + 0.35) / 0.7)
                    core_rgb = lerp_rgb((125.0, 249.0, 255.0), (14.0, 165.0, 233.0), ct)
                    if nx < 0.0 and ny < 0.0:
                        core_rgb = lerp_rgb(core_rgb, (240.0, 253.0, 255.0), 0.35)
                    elif nx >= 0.0 and ny >= 0.0:
                        core_rgb = lerp_rgb(core_rgb, (3.0, 105.0, 161.0), 0.28)
                    pixel = blend_over(pixel, core_rgb, core_a * 0.96)

            if abs(nx) <= bbox_x and abs(ny) <= bbox_y:
                dl = sd_polygon(nx, ny, edges_l)
                dr = sd_polygon(nx, ny, edges_r)

                d_min_sh = min(
                    sd_polygon(nx, ny - 0.024, edges_l),
                    sd_polygon(nx, ny - 0.024, edges_r),
                )
                if d_min_sh < 0.048:
                    sh_a = (1.0 - smoothstep(-0.01, 0.048, d_min_sh)) * 0.38
                    pixel = blend_over(pixel, (3.0, 7.0, 18.0), sh_a)

                grad_t = clamp01((ny + Y_RAIL) / (2.0 * Y_RAIL))
                col_l = lerp_rgb((92.0, 212.0, 248.0), (14.0, 165.0, 233.0), grad_t)
                col_r = lerp_rgb((64.0, 156.0, 255.0), (29.0, 78.0, 216.0), grad_t)

                if -px_unit * 2.5 < dl < aa:
                    col_l = lerp_rgb(col_l, (224.0, 247.0, 255.0), 0.20)
                if -px_unit * 2.5 < dr < aa:
                    col_r = lerp_rgb(col_r, (210.0, 238.0, 255.0), 0.18)

                al = clamp01(0.5 - dl / (2.0 * aa))
                ar = clamp01(0.5 - dr / (2.0 * aa))

                d_cross = math.hypot(nx, abs(ny) - dy_dia)
                w_cross = 1.0 - smoothstep(HALF_W * 1.4, HALF_W * 2.9, d_cross)

                if ny < 0.0:
                    under_a, under_col, over_d, over_a, over_col = ar, col_r, dl, al, col_l
                else:
                    under_a, under_col, over_d, over_a, over_col = al, col_l, dr, ar, col_r

                if under_a > 0.0:
                    raw_cut = smoothstep(GAP_W - aa, GAP_W + aa, over_d)
                    cut = 1.0 - w_cross * (1.0 - raw_cut)
                    raw_ao = 0.48 + 0.52 * smoothstep(GAP_W, GAP_W + 0.06, over_d)
                    ao = 1.0 - w_cross * (1.0 - raw_ao)
                    shaded_under = (under_col[0] * ao, under_col[1] * ao, under_col[2] * ao)
                    pixel = blend_over(pixel, shaded_under, under_a * cut)

                if over_a > 0.0:
                    pixel = blend_over(pixel, over_col, over_a)

            idx = row_off + px_i * 4
            buf[idx] = int(clamp01(pixel[0] / 255.0) * 255.0 + 0.5)
            buf[idx + 1] = int(clamp01(pixel[1] / 255.0) * 255.0 + 0.5)
            buf[idx + 2] = int(clamp01(pixel[2] / 255.0) * 255.0 + 0.5)
            buf[idx + 3] = int(clamp01(pixel[3]) * 255.0 + 0.5)

    return bytes(buf), poly_l, poly_r


def downsample_box(rgba: bytes, src_s: int, dst_s: int) -> bytes:
    if src_s == dst_s:
        return rgba
    scale = src_s // dst_s
    out = bytearray(dst_s * dst_s * 4)
    inv = 1.0 / (scale * scale)
    for dy in range(dst_s):
        for dx in range(dst_s):
            r = g = b = a = 0.0
            for sy in range(dy * scale, (dy + 1) * scale):
                for sx in range(dx * scale, (dx + 1) * scale):
                    idx = (sy * src_s + sx) * 4
                    sa = rgba[idx + 3] / 255.0
                    r += rgba[idx] * sa
                    g += rgba[idx + 1] * sa
                    b += rgba[idx + 2] * sa
                    a += sa
            a_avg = a * inv
            oi = (dy * dst_s + dx) * 4
            if a_avg > 1e-5:
                out[oi] = min(255, int(r * inv / a_avg + 0.5))
                out[oi + 1] = min(255, int(g * inv / a_avg + 0.5))
                out[oi + 2] = min(255, int(b * inv / a_avg + 0.5))
                out[oi + 3] = min(255, int(a_avg * 255.0 + 0.5))
    return bytes(out)


def make_png(size: int, rgba: bytes) -> bytes:
    """Encode top-down RGBA bytes as a PNG."""
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw = bytearray()
    stride = size * 4
    for y in range(size):
        raw.append(0)
        raw.extend(rgba[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw), level=9))
        + chunk(b"IEND", b"")
    )


def make_dib(size: int, rgba: bytes) -> bytes:
    """Encode 32-bit BGRA bottom-up DIB + 1bpp AND mask for classic ICO sizes."""
    hdr = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, size * size * 4, 0, 0, 0, 0)
    xor_buf = bytearray()
    and_stride = ((size + 31) // 32) * 4
    and_buf = bytearray(and_stride * size)

    for row_idx, y in enumerate(range(size - 1, -1, -1)):
        row = rgba[y * size * 4 : (y + 1) * size * 4]
        for x in range(size):
            r, g, b, a = row[x * 4 : x * 4 + 4]
            xor_buf.extend((b, g, r, a))
            if a == 0:
                byte_pos = row_idx * and_stride + (x // 8)
                and_buf[byte_pos] |= 1 << (7 - (x % 8))

    return hdr + bytes(xor_buf) + bytes(and_buf)


def build_svg(poly_l: list[tuple[float, float]], poly_r: list[tuple[float, float]]) -> str:
    bx = (1.0 - BADGE_HALF) * 256.0
    bw = BADGE_HALF * 512.0
    br = BADGE_R * 256.0

    def pts_attr(poly: list[tuple[float, float]]) -> str:
        return " ".join(f"{256.0 + x * 256.0:.1f},{256.0 + y * 256.0:.1f}" for x, y in poly)

    j_scale = ORIG_JEWEL_NORMAL_R / ORIG_DIA_NORM
    cx_r = ORIG_DX_DIA * j_scale * 256.0
    cy_r = ORIG_DY_DIA * j_scale * 256.0
    _, _, _, dy_dia = build_ribbon_polygons()
    y_split = 256.0

    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512">
  <defs>
    <linearGradient id="bgDark" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#111E38"/>
      <stop offset="100%" stop-color="#091122"/>
    </linearGradient>
    <linearGradient id="rimGrad" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#56CCF2"/>
      <stop offset="100%" stop-color="#2563EB"/>
    </linearGradient>
    <linearGradient id="gradL" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#5CD4F8"/>
      <stop offset="100%" stop-color="#0EA5E9"/>
    </linearGradient>
    <linearGradient id="gradR" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#409CFF"/>
      <stop offset="100%" stop-color="#1D4ED8"/>
    </linearGradient>
    <linearGradient id="coreGrad" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#7DF9FF"/>
      <stop offset="100%" stop-color="#0EA5E9"/>
    </linearGradient>
    <clipPath id="upperHalf"><rect x="0" y="0" width="512" height="{y_split:.1f}"/></clipPath>
    <clipPath id="lowerHalf"><rect x="0" y="{y_split:.1f}" width="512" height="{512.0 - y_split:.1f}"/></clipPath>
  </defs>
  <rect x="{bx:.1f}" y="{bx:.1f}" width="{bw:.1f}" height="{bw:.1f}" rx="{br:.1f}" fill="url(#bgDark)" stroke="url(#rimGrad)" stroke-opacity="0.55" stroke-width="{BORDER_PX:.1f}"/>
  <polygon points="256,{256-cy_r:.1f} {256+cx_r:.1f},256 256,{256+cy_r:.1f} {256-cx_r:.1f},256" fill="url(#coreGrad)"/>
  <g clip-path="url(#upperHalf)">
    <polygon points="{pts_attr(poly_r)}" fill="url(#gradR)"/>
    <polygon points="{pts_attr(poly_l)}" fill="url(#gradL)" stroke="#091122" stroke-width="10" stroke-linejoin="miter"/>
    <polygon points="{pts_attr(poly_l)}" fill="url(#gradL)"/>
  </g>
  <g clip-path="url(#lowerHalf)">
    <polygon points="{pts_attr(poly_l)}" fill="url(#gradL)"/>
    <polygon points="{pts_attr(poly_r)}" fill="url(#gradR)" stroke="#091122" stroke-width="10" stroke-linejoin="miter"/>
    <polygon points="{pts_attr(poly_r)}" fill="url(#gradR)"/>
  </g>
</svg>
"""


def build_ico(master_512: bytes, sizes: list[int]) -> bytes:
    images: list[tuple[int, bytes]] = []
    for s in sizes:
        rgba = downsample_box(master_512, 512, s)
        data = make_png(s, rgba) if s >= 256 else make_dib(s, rgba)
        images.append((s, data))

    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries = bytearray()
    payload = bytearray()
    for s, data in images:
        dim = 0 if s >= 256 else s
        entries.extend(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset))
        payload.extend(data)
        offset += len(data)
    return header + bytes(entries) + bytes(payload)


def main() -> None:
    branding_dir = Path(__file__).resolve().parent.parent / "branding"
    branding_dir.mkdir(parents=True, exist_ok=True)

    master_512, poly_l, poly_r = render_master(512)
    ico_path = branding_dir / "icon.ico"
    svg_path = branding_dir / "icon.svg"

    ico_bytes = build_ico(master_512, [16, 32, 48, 256])
    ico_path.write_bytes(ico_bytes)
    svg_path.write_text(build_svg(poly_l, poly_r), encoding="utf-8")

    print(f"Generated {ico_path} ({len(ico_bytes)} bytes) and {svg_path} ({svg_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
