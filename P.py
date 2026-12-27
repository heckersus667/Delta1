#!/usr/bin/env python3
"""
delta_keyless.py — strip the Delta key system out of a Delta iOS IPA.

Reads the IPA, locates libgloop.dylib, and applies the five bypass layers
against verified instruction anchors, then repacks. Anchors that miss their
expected bytes are relocated by nearest-match scan inside __text; if a
critical layer still can't be placed the run aborts instead of shipping a
half-patched binary.

  python3 delta_keyless.py Delta-x.y.ipa [-o out.ipa] [--dry-run] [--report]
"""
import argparse, plistlib, shutil, struct, sys, tempfile, zipfile
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
CPU_ARM64 = 0x0100000C
LC_SEGMENT_64 = 0x19
NOP = 0x1F2003D5
RET = 0xC0035FD6
MOV_W0_0 = 0x52800020
MOV_W0_1 = 0x52800020 | (1 << 5)
MOV_X0_0 = 0xAA1F03E0
SCAN_WINDOW = 0x8000
CAVE = 0xE555E8

def enc_b(src, dst):
    d = dst - src
    assert d % 4 == 0 and -(1 << 27) <= d < (1 << 27), (hex(src), hex(dst))
    return 0x14000000 | ((d >> 2) & 0x03FFFFFF)

def enc_bl(src, dst):
    d = dst - src
    assert d % 4 == 0 and -(1 << 27) <= d < (1 << 27), (hex(src), hex(dst))
    return 0x94000000 | ((d >> 2) & 0x03FFFFFF)

# (layer, offset, expected word, replacement word or callable(src)->word)
PATCHES = [
    # L1 keychain cache
    ("L1", 0x3BC718, 0xB4012A73, NOP),
    ("L1", 0x3BC71C, 0xB4012A48, NOP),
    ("L1", 0x3BC7DC, 0x35012454, NOP),
    ("L1", 0x3BC7E4, 0xB4012408, NOP),
    # L2 http poll result
    ("L2", 0x362DC0, 0x540000C1, NOP),
    ("L2", 0x362DCC, 0x36000068, NOP),
    # L5 runtime re-check
    ("L5", 0x1C2B3C, 0x54000081, NOP),
    ("L5", 0x1C2B44, 0x97FFCDAC, NOP),
    ("L5", 0x1C2B48, 0x360001A0, lambda s: enc_b(s, 0x1C2B7C)),
    # L3 force valid path, kill overlay presenter
    ("L3", 0x392D54, 0x37025168, 0x1400128B),
    ("L4", 0x3A20AC, 0xD10543FF, lambda s: enc_b(s, CAVE + 0x198)),
    ("L6", 0x38E2F0, 0x540251E0, 0x1400128F),
    ("L7", 0x38E2DC, 0x94239F05, NOP),
    ("L7", 0x392D38, 0x94238C6E, NOP),
    ("L7", 0x397790, 0x5404A9C1, NOP),
    ("L7", 0x39779C, 0x5404A961, NOP),
    ("L7", 0x38E29C, 0xD63F0200, NOP),
    ("L8", 0x397868, 0xB402E773, 0x1400173B),
    ("L9", 0x33B3A4, 0xD10243FF, MOV_X0_0),
    ("L9", 0x33B3A8, 0xA9074FF4, RET),
    ("L10", 0x3A4ED4, 0xD10283FF, lambda s: enc_b(s, CAVE + 0x210)),
    ("L11", 0x341FD8, 0x9424CDAA, NOP),
    ("L11", 0x3A4E9C, 0x942341F9, NOP),
    ("L11", 0x2E93E4, 0x942630A7, NOP),
    ("L11", 0x2E9D64, 0x94262E47, NOP),
    ("L11", 0x2EA6F4, 0x94262BE3, NOP),
    ("L11", 0x2EB06C, 0x94262985, NOP),
    ("L12", 0x2EB078, 0x94262A87, NOP),
    ("L12", 0x33EA4C, 0xD10343FF, RET),
    ("L12", 0x2D0770, 0x6DB923E9, lambda s: enc_b(s, CAVE + 0x24C)),
    ("L13", 0x3532A0, 0x94248910, NOP),
    ("L13", 0x353390, 0x942488D4, NOP),
    ("L13", 0x2E8A50, 0x94263405, NOP),
    ("L13", 0x2C9928, 0x9426AF6E, NOP),
    ("L13", 0x3A45A8, 0x9423452F, NOP),
    ("L14", 0x38E274, 0xA9BA6FFC, lambda s: enc_b(s, CAVE + 0x11C)),
    ("L14", 0x362DFC, 0x14244A39, NOP),
    ("L14", 0x3AFDD0, 0x94231647, NOP),
    ("L14", 0x3BC5C4, 0x9422E44A, NOP),
    ("L14", 0x38E344, 0x14000215, NOP),
    ("L14", 0x38E3C8, 0x35003E65, NOP),
    ("L15", 0x3BD9D4, 0x9422E02D, NOP),
    ("L15", 0x3BE2FC, 0x9422DDE3, NOP),
    ("L15", 0x3BEC60, 0x9422DB8A, NOP),
    ("L15b", 0x3A4EA4, 0x942342FC, NOP),
    ("L16", 0x3AEBF8, 0x94231BA4, NOP),
    ("L16", 0x3BF54C, 0x9422D94F, NOP),
    ("L18", 0x3AFE14, 0xB4000080, 0x14000004),
    ("L19", 0x3BC648, 0xD10543FF, lambda s: enc_b(s, CAVE + 0x158)),
    ("L19", 0x3BC64C, 0xA9115FF8, RET),
    ("L20", 0x3AFE14, 0x14000004, lambda s: enc_bl(s, CAVE)),
]

# cave stubs: offset from CAVE -> words
STUBS = {
    0x000: (RET,),                # log hook (BL target) - just return
    0x11C: (MOV_W0_0, RET),       # probe stub D
    0x158: (MOV_W0_1, RET),       # L19 fn -> report success
    0x198: (RET,),                # overlay presenter -> never draws
    0x210: (MOV_W0_0, RET),       # probe stub E
    0x24C: (MOV_W0_0, RET),       # probe stub F
}
CRITICAL = {"L1", "L2", "L3", "L4"}

def rd32(buf, o):
    return struct.unpack_from("<I", buf, o)[0]

def wr32(buf, o, w):
    struct.pack_into("<I", buf, o, w)

def slices(data):
    magic = rd32(data, 0)
    if magic == MH_MAGIC_64:
        return [(0, len(data))]
    if magic in (FAT_MAGIC, FAT_MAGIC_64):
        n = struct.unpack_from(">I", data, 4)[0]
        wide = magic == FAT_MAGIC_64
        step = 32 if wide else 20
        out = []
        for i in range(n):
            base = 8 + i * step
            cputype = struct.unpack_from(">i", data, base)[0] & 0xFFFFFFFF
            off = struct.unpack_from(">I", data, base + 8)[0]
            size = struct.unpack_from(">I", data, base + 12)[0]
            if cputype & 0xFFFFFFFF == CPU_ARM64:
                out.append((off, size))
        return out
    return []

def text_range(data, base):
    ncmds = rd32(data, base + 16)
    p = base + 32
    for _ in range(ncmds):
        cmd, size = rd32(data, p), rd32(data, p + 4)
        if cmd == LC_SEGMENT_64 and data[p + 8:p + 14] == b"__TEXT":
            return rd32(data, p + 40), rd32(data, p + 48)
        p += size
    return None

def place(buf, base, off, expect, repl, window):
    """Return (absolute_offset, word, status)."""
    a = base + off
    cur = rd32(buf, a)
    word = repl(a) if callable(repl) else repl
    if cur == word:
        return a, word, "already"
    if cur == expect:
        return a, word, "exact"
    lo, hi = max(base, a - window), min(len(buf) - 4, a + window)
    hits = [o for o in range(lo, hi, 4) if rd32(buf, o) == expect]
    if not hits:
        return a, word, "miss"
    best = min(hits, key=lambda o: abs(o - a))
    drift = best - a
    wr32(buf, best, word)
    return best, word, f"moved{drift:+#x}"

def patch_macho(buf, report, dry):
    total = {}
    for base, _size in slices(buf):
        tr = text_range(buf, base)
        if not tr:
            continue
        for layer, off, expect, repl in PATCHES:
            a, word, st = place(buf, base, off, expect, repl, SCAN_WINDOW)
            total.setdefault(layer, []).append(st)
            if report or st != "exact":
                print(f"  {layer:<4} {off:#09x} -> {a:#09x} {st}")
            if st != "miss" and not dry and st != "already":
                wr32(buf, a, word)
        if dry:
            continue
        for soff, words in STUBS.items():
            ca = base + CAVE + soff
            if any(rd32(buf, ca + 4 * i) for i in range(len(words))):
                print(f"  cave {ca:#x} not zero, skipping")
                continue
            for i, w in enumerate(words):
                wr32(buf, ca + 4 * i, w)
    missed = {l for l, v in total.items() if "miss" in v}
    bad = missed & CRITICAL
    if bad:
        sys.exit(f"critical anchors missed: {sorted(bad)} (build too far from 2.741?)")
    if missed:
        print(f"  warning: non-critical misses {sorted(missed)}")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ipa")
    ap.add_argument("-o", "--out")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--report", action="store_true")
    a = ap.parse_args()
    src = Path(a.ipa)
    out = Path(a.out or src.with_name(src.stem + "_keyless.ipa"))

    with tempfile.TemporaryDirectory() as td:
        with zipfile.ZipFile(src) as z:
            z.extractall(td)
        dylib = Path(td, "Payload/Roblox.app/libgloop.dylib")
        plist = Path(td, "Payload/Roblox.app/Info.plist")
        if not dylib.exists():
            sys.exit("not a Delta IPA (no Payload/Roblox.app/libgloop.dylib)")
        buf = bytearray(dylib.read_bytes())
        patch_macho(buf, a.report, a.dry_run)
        if not a.dry_run:
            dylib.write_bytes(buf)
            if plist.exists():
                pl = plistlib.loads(plist.read_bytes())
                pl["CFBundleDisplayName"] = "Delta Keyless"
                pl["CFBundleName"] = "Delta Keyless"
                plist.write_bytes(plistlib.dumps(pl, fmt=plistlib.FMT_BINARY))
            shutil.rmtree(Path(td, "Payload/Roblox.app/_CodeSignature"), ignore_errors=True)
            with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
                for p in Path(td, "Payload").rglob("*"):
                    z.write(p, p.relative_to(td))
            print(f"\nwrote {out} ({out.stat().st_size:,} bytes)")

if __name__ == "__main__":
    main()
