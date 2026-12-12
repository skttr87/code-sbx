"""Generate a COFF x86_64 .rsrc object with RT_ICON, RT_GROUP_ICON, RT_VERSION, and RT_MANIFEST."""
import struct
import sys
import tomllib
from pathlib import Path

RT_ICON = 3
RT_GROUP_ICON = 14
RT_VERSION = 16
RT_MANIFEST = 24
LANG_EN_US = 1033


def align4(data: bytes) -> bytes:
    rem = len(data) % 4
    return data + (b"\x00" * (4 - rem) if rem else b"")


def utf16z(text: str) -> bytes:
    return (text + "\0").encode("utf-16-le")


def parse_ico(ico_bytes: bytes) -> tuple[list[bytes], bytes]:
    """Return (icon_payloads, grp_icon_dir_bytes) from an .ico file."""
    reserved, img_type, count = struct.unpack_from("<HHH", ico_bytes, 0)
    if reserved != 0 or img_type != 1 or count == 0:
        raise ValueError("Invalid ICO header")

    grp_entries = bytearray()
    payloads: list[bytes] = []
    for idx in range(count):
        off = 6 + idx * 16
        w, h, colors, res, planes, bpp, size, img_off = struct.unpack_from("<BBBBHHII", ico_bytes, off)
        payload = ico_bytes[img_off : img_off + size]
        if len(payload) != size:
            raise ValueError(f"Truncated ICO image {idx}")
        payloads.append(payload)
        grp_entries.extend(struct.pack("<BBBBHHIH", w, h, colors, res, planes, bpp, size, idx + 1))

    grp_dir = struct.pack("<HHH", 0, 1, count) + bytes(grp_entries)
    return payloads, grp_dir


def build_version_string(key: str, val: str) -> bytes:
    key_b = utf16z(key)
    val_b = utf16z(val)
    val_wchars = len(val) + 1
    body = align4(struct.pack("<HHH", 0, val_wchars, 1) + key_b) + val_b
    total_len = len(body)
    return align4(struct.pack("<HHH", total_len, val_wchars, 1) + body[6:])


def build_version_info(brand: dict[str, str], exe_name: str) -> bytes:
    ver_str = brand.get("version", "0.1.4")
    parts = [int(p) for p in ver_str.split(".")[:4]]
    while len(parts) < 4:
        parts.append(0)
    maj, min_, pat, bld = parts
    ver_ms = (maj << 16) | min_
    ver_ls = (pat << 16) | bld

    fixed = struct.pack(
        "<13I",
        0xFEEF04BD,
        0x00010000,
        ver_ms,
        ver_ls,
        ver_ms,
        ver_ls,
        0x3F,
        0,
        0x00040004,  # VOS_NT_WINDOWS32
        0x00000001,  # VFT_APP
        0,
        0,
        0,
    )

    strings = [
        ("CompanyName", brand.get("company_name", "Ihsan")),
        ("FileDescription", brand.get("description", "code-sbx")),
        ("FileVersion", ver_str),
        ("InternalName", exe_name),
        ("LegalCopyright", brand.get("copyright", "Copyright 2026 Ihsan")),
        ("OriginalFilename", exe_name),
        ("ProductName", brand.get("product_name", "code-sbx")),
        ("ProductVersion", ver_str),
    ]
    str_children = b"".join(build_version_string(k, v) for k, v in strings)

    st_hdr = align4(struct.pack("<HHH", 0, 0, 1) + utf16z("040904b0")) + str_children
    st_blk = align4(struct.pack("<HHH", len(st_hdr), 0, 1) + st_hdr[6:])

    sfi_hdr = align4(struct.pack("<HHH", 0, 0, 1) + utf16z("StringFileInfo")) + st_blk
    sfi_blk = align4(struct.pack("<HHH", len(sfi_hdr), 0, 1) + sfi_hdr[6:])

    var_hdr = align4(struct.pack("<HHH", 0, 4, 0) + utf16z("Translation")) + struct.pack("<HH", 0x0409, 0x04B0)
    var_blk = align4(struct.pack("<HHH", len(var_hdr), 4, 0) + var_hdr[6:])

    vfi_hdr = align4(struct.pack("<HHH", 0, 0, 1) + utf16z("VarFileInfo")) + var_blk
    vfi_blk = align4(struct.pack("<HHH", len(vfi_hdr), 0, 1) + vfi_hdr[6:])

    root_hdr = align4(struct.pack("<HHH", 0, len(fixed), 0) + utf16z("VS_VERSION_INFO")) + fixed + sfi_blk + vfi_blk
    return struct.pack("<HHH", len(root_hdr), len(fixed), 0) + root_hdr[6:]


def build_manifest() -> bytes:
    return (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        b'<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">\n'
        b'  <application xmlns="urn:schemas-microsoft-com:asm.v3">\n'
        b'    <windowsSettings>\n'
        b'      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>\n'
        b'    </windowsSettings>\n'
        b'  </application>\n'
        b'  <dependency>\n'
        b'    <dependentAssembly>\n'
        b'      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>\n'
        b'    </dependentAssembly>\n'
        b'  </dependency>\n'
        b'</assembly>\n'
    )


def build_rsrc_coff(resources: dict[int, dict[int, bytes]]) -> bytes:
    """Build a COFF x86_64 object with a single .rsrc section for integer-ID resources."""
    sorted_types = sorted(resources.keys())

    # Calculate directory tree size first
    # Root dir: 16 + 8 * num_types
    root_size = 16 + 8 * len(sorted_types)
    type_dir_offsets: dict[int, int] = {}
    id_dir_offsets: dict[tuple[int, int], int] = {}

    cursor = root_size
    for rtype in sorted_types:
        type_dir_offsets[rtype] = cursor
        ids = sorted(resources[rtype].keys())
        cursor += 16 + 8 * len(ids)

    for rtype in sorted_types:
        for rid in sorted(resources[rtype].keys()):
            id_dir_offsets[(rtype, rid)] = cursor
            cursor += 16 + 8 * 1  # single language entry (LANG_EN_US)

    data_entry_offsets: dict[tuple[int, int], int] = {}
    for rtype in sorted_types:
        for rid in sorted(resources[rtype].keys()):
            data_entry_offsets[(rtype, rid)] = cursor
            cursor += 16

    # Build directory tree bytes
    tree = bytearray()
    tree.extend(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(sorted_types)))
    for rtype in sorted_types:
        tree.extend(struct.pack("<II", rtype, 0x80000000 | type_dir_offsets[rtype]))

    for rtype in sorted_types:
        ids = sorted(resources[rtype].keys())
        tree.extend(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(ids)))
        for rid in ids:
            tree.extend(struct.pack("<II", rid, 0x80000000 | id_dir_offsets[(rtype, rid)]))

    for rtype in sorted_types:
        for rid in sorted(resources[rtype].keys()):
            tree.extend(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1))
            tree.extend(struct.pack("<II", LANG_EN_US, data_entry_offsets[(rtype, rid)]))

    # Append data entries + payloads + relocations
    payloads = bytearray()
    relocs = bytearray()
    data_start = cursor
    reloc_count = 0

    for rtype in sorted_types:
        for rid in sorted(resources[rtype].keys()):
            raw = resources[rtype][rid]
            rva = data_start + len(payloads)
            de_off = data_entry_offsets[(rtype, rid)]
            tree.extend(struct.pack("<IIII", rva, len(raw), 0, 0))
            # IMAGE_REL_AMD64_ADDR32NB (3) on OffsetToData field against symbol 0 (.rsrc)
            relocs.extend(struct.pack("<IIH", de_off, 0, 3))
            reloc_count += 1
            payloads.extend(align4(raw))

    rsrc = bytes(tree) + bytes(payloads)

    sec_hdr_off = 20
    rsrc_off = sec_hdr_off + 40
    reloc_off = rsrc_off + len(rsrc)
    sym_off = reloc_off + len(relocs)

    sym = struct.pack("<8sIhHBB", b".rsrc\x00\x00\x00", 0, 1, 0, 3, 0)
    strtab = struct.pack("<I", 4)
    coff_hdr = struct.pack("<HHIIIHH", 0x8664, 1, 0, sym_off, 1, 0, 0)
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".rsrc\x00\x00\x00",
        0,
        0,
        len(rsrc),
        rsrc_off,
        reloc_off,
        0,
        reloc_count,
        0,
        0x40000040,
    )
    return coff_hdr + sec_hdr + rsrc + bytes(relocs) + sym + strtab


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: gen_rsrc.py <output.o> [exe_name]", file=sys.stderr)
        sys.exit(2)

    out_path = Path(sys.argv[1])
    exe_name = sys.argv[2] if len(sys.argv) > 2 else "code-sbx.exe"
    root = Path(__file__).resolve().parent.parent

    brand = tomllib.loads((root / "branding" / "brand.toml").read_text(encoding="utf-8"))
    ico_bytes = (root / "branding" / "icon.ico").read_bytes()
    icon_payloads, grp_dir = parse_ico(ico_bytes)

    resources: dict[int, dict[int, bytes]] = {
        RT_ICON: {idx + 1: data for idx, data in enumerate(icon_payloads)},
        RT_GROUP_ICON: {1: grp_dir},
        RT_VERSION: {1: build_version_info(brand, exe_name)},
        RT_MANIFEST: {1: build_manifest()},
    }

    coff = build_rsrc_coff(resources)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(coff)


if __name__ == "__main__":
    main()
