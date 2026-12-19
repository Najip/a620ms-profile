"""Inspect the BIOSTAR A620MS AMD Overclocking profile menu offline.

The default operation is read-only. All outputs are experimental analysis
artifacts. Do not flash them. No firmware signatures are generated or verified.
"""
import argparse
import hashlib
import lzma
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

SIZE = 32 << 20
KNOWN = {
    "A62DQ924.BSS": "1e6f9620741d4979e2f4306dfed6059aae5474d11c6ec541b06543261ea661c3",
    "A62DQB18.BSS": "9aae02034b737f5a6dc832abfe58cbabdc35a09f08930c3cd61289ae5551d9c0",
}
FV_ID = UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3").bytes_le
OUTER = UUID("9e21fd93-9c72-4c15-8c4b-e77f1db2d792").bytes_le
DRIVER = UUID("442ba91e-b0a8-499f-94f7-2e922c9aae0d").bytes_le
GUIDED = UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf").bytes_le + b"\x18\0\x01\0"
FORMSET = bytes.fromhex("0ea731c69ae3ed485e44904255b34f4058410800090001719903934585044bb45e32eb8326040e")
MAIN = bytes.fromhex("018600010800")
# IFR SuppressIf / Uint64(1), separators, Last Saved, Load, Save, scope ends.
GROUP = bytes.fromhex("""
0a82450a0100000000000000 028706000000002902 028706000000002902
0c8fa802a90225100000ffff0400002902 028706000000002902
0c8faa02ab0224100000ffff0400002902 0c8fac02ad0223100000ffff0400002902 29022902
""")
VISIBLE = GROUP[:4] + b"\0" + GROUP[5:]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def num(data):
    return int.from_bytes(data, "little")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique(data, pattern, name):
    at = data.find(pattern)
    check(at >= 0 and data.find(pattern, at + 1) < 0, f"expected exactly one {name}")
    return at


def profile_offset(body, visible=False):
    """Match the group only at an opcode boundary under the expected IFR scopes."""
    pe = num(body[60:64])
    check(body.startswith(b"MZ") and body[pe:pe+6] == b"PE\0\0\x64\x86"
          and body[pe+24:pe+26] == b"\x0b\x02", "unexpected PE32+ header")
    check(body[pe+88:pe+92] == bytes(4) and body[pe+168:pe+176] == bytes(8),
          "unexpected PE checksum or certificate directory")
    for label in ("Load Profile", "Save Profile", "Load Last Saved Setting", "AMD Overclocking"):
        check((label + "\0").encode("utf-16le") in body, "missing " + label)
    target = unique(body, VISIBLE if visible else GROUP, "profile action group")
    check((GROUP if visible else VISIBLE) not in body, "mixed profile groups")
    pos = unique(body, FORMSET, "AMD form set")
    end = pos - 4 + num(body[pos-4:pos-1])
    check(pos >= 4 and body[pos-1] == 2 and pos < target
          and target + len(GROUP) <= end <= len(body), "invalid IFR package")
    stack = []
    found = False
    while pos < end:
        check(pos + 2 <= end, "short IFR header")
        op, flags = body[pos:pos+2]
        length = flags & 127
        check(2 <= length <= end - pos, "invalid IFR length")
        if pos == target:
            check(stack == [FORMSET, MAIN], "unexpected profile scope")
            found = True
        if op == 0x29:
            check(stack and flags == 2, "unexpected IFR end")
            stack.pop()
        elif flags & 128:
            stack.append(body[pos:pos+length])
        pos += length
    check(found and not stack, "invalid IFR structure")
    return target + 4


def volume_file(data, base, guid, kind):
    """Walk standard FFS2 entries on the two observed A620MS volume layouts."""
    header = data[base:base+72]
    check(len(header) == 72 and header[16:32] == FV_ID and header[40:44] == b"_FVH"
          and num(header[48:50]) == 72 and num(header[52:54]) == 96
          and num(header[44:48]) & 0x800, "unknown volume layout")
    check(sum(struct.unpack("<36H", header)) % 65536 == 0, "volume checksum")
    size = num(header[32:40])
    end = base + size
    check(120 <= size <= len(data)-base and num(header[56:60])*num(header[60:64]) == size
          and num(data[base+112:base+116]) == 20, "invalid volume bounds")
    pos = base + 120
    matches = []
    while pos + 24 <= end:
        h = data[pos:pos+24]
        if h == b"\xff"*24:
            break
        n = num(h[20:23])
        check(24 <= n <= end-pos and not h[19] & 1, "invalid FFS size")
        check((sum(h[:23])-h[17]) % 256 == 0, "FFS header checksum")
        if h[:16] == guid:
            check(h[17:20] == bytes([0xaa, kind, 0]) and h[23] == 0xf8,
                  "unsupported target FFS attributes")
            matches.append((pos, pos+n))
        pos = (pos+n+7) & ~7
    check(len(matches) == 1, "expected one target FFS file")
    check(pos <= end and data[pos:end] == b"\xff"*(end-pos), "unexpected volume tail")
    return (*matches[0], end)


def driver_range(raw):
    check(raw[:12] == bytes.fromhex("0c0000190000000000000000")
          and raw[15] == 0x17 and num(raw[12:15]) == len(raw)-12, "bad nested section")
    start, end, limit = volume_file(raw, 16, DRIVER, 7)
    check(limit == len(raw), "unexpected nested volume length")
    pos = start + 24
    parts = {}
    while pos < end:
        check(pos+4 <= end, "short section")
        n = num(raw[pos:pos+3])
        kind = raw[pos+3]
        check(4 <= n <= end-pos and kind not in parts, "invalid driver section")
        parts[kind] = (pos+4, pos+n)
        pos = (pos+n+3) & ~3
    check(16 in parts and 21 in parts and raw[slice(*parts[21])] == "AodDxe\0".encode("utf-16le"),
          "expected AodDxe PE32 and UI sections")
    return parts[16]


@dataclass
class Layout:
    start: int
    end: int
    limit: int
    raw: bytes
    first: int
    last: int
    offset: int


def inspect(image, name, visible=False):
    check(len(image) == SIZE and re.fullmatch(r"A62DQ[A-Z0-9]{3}\.BSS", name),
          "expected original 32 MiB A62DQxxx.BSS")
    start, end, limit = volume_file(image, 16 << 20, OUTER, 11)
    check(image[end:limit] == b"\xff"*(limit-end), "target must be the last file")
    section = image[start+24:end]
    check(num(section[:3]) == len(section) and section[3:24] == b"\x02"+GUIDED,
          "unexpected compression section")
    stream = section[24:]
    check(stream[:5] == bytes.fromhex("5d00000001") and 0 < num(stream[5:13]) < 1 << 24,
          "unexpected LZMA header")
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=64 << 20)
    raw = dec.decompress(stream, max_length=1 << 24)
    check(dec.eof and not dec.unused_data and len(raw) == num(stream[5:13]), "invalid LZMA stream")
    check(set(re.findall(rb"A620MS \((A62DQ[A-Z0-9]{3}\.BSS)\)", raw)) == {name.encode()},
          "board or version mismatch")
    first, last = driver_range(raw)
    offset = profile_offset(raw[first:last], visible)
    return Layout(start, end, limit, raw, first, last, offset)


def patched_raw(layout):
    index = layout.first + layout.offset
    raw = layout.raw
    check(raw[index] == 1, "unexpected original byte")
    result = raw[:index] + b"\0" + raw[index+1:]
    check(profile_offset(result[layout.first:layout.last], True) == layout.offset,
          "patch verification failed")
    return result


def rebuild(image, name):
    """Repack the final FFS file for offline inspection of known releases only."""
    check(KNOWN.get(name) == sha(image), "lab rebuild requires a known original SHA-256")
    layout = inspect(image, name)
    raw = patched_raw(layout)
    stream = lzma.compress(raw, format=lzma.FORMAT_ALONE, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 24, "preset": 7}
    ])
    stream = stream[:5] + len(raw).to_bytes(8, "little") + stream[13:]
    start = layout.start
    header = bytearray(image[start:start+48])
    size = len(stream)+48
    check(size < 0xffffff and start+size <= layout.limit, "compressed file does not fit")
    header[20:23] = size.to_bytes(3, "little")
    header[24:27] = (size-24).to_bytes(3, "little")
    # FFS header checksum excludes state and file checksum. Data checksum is fixed AA.
    header[16] = 0
    header[16] = (header[17]-sum(header[:23])) & 255
    tail = max(layout.end, start+size)
    result = image[:start] + bytes(header) + stream + b"\xff"*(tail-start-size) + image[tail:]
    after = inspect(result, name, True)
    check(after.start == start and after.raw == raw and after.offset == layout.offset
          and result[:start] == image[:start] and result[tail:] == image[tail:],
          "repack verification failed")
    return result


def write_new(dest, data):
    with dest.open("xb") as handle:
        handle.write(data)
    check(dest.read_bytes() == data, "readback failed")
    print(f"{dest}  SHA-256 {sha(data)}")
    print("Experimental offline output. DO NOT FLASH.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("bios", type=Path)
    modes = cli.add_mutually_exclusive_group()
    modes.add_argument("--patch-module", action="store_true", help="write a patched PE32 body")
    modes.add_argument("--rebuild-lab", action="store_true", help="repack known builds for offline tests")
    args = cli.parse_args()
    src = args.bios
    name = src.name.upper()
    check(src.stat().st_size == SIZE, "expected a 32 MiB file")
    image = src.read_bytes()
    digest = sha(image)
    print(f"{name}  SHA-256 {digest}")
    if name in KNOWN:
        check(digest == KNOWN[name], "known release hash mismatch")
    else:
        print("Unreviewed release. Structural match only. Lab rebuild unavailable.")
    layout = inspect(image, name)
    print(f"AodDxe +{layout.offset:#x}: profile group SuppressIf constant 1 -> 0")
    if args.rebuild_lab:
        write_new(src.with_suffix(".offline-lab.bin"), rebuild(image, name))
    elif args.patch_module:
        write_new(src.with_suffix(".AodDxe.experimental.pe32"),
                  patched_raw(layout)[layout.first:layout.last])
    else:
        print("Dry run passed. No output written.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, lzma.LZMAError) as exc:
        raise SystemExit("Stopped: " + str(exc))
