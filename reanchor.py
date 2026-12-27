#!/usr/bin/env python3
"""
reanchor.py - recover the anchor table against a rebuilt libgloop.

Votes every occurrence of each known instruction against the offset it used to
live at. A real layout shift produces one delta that many anchors agree on; a
recompile produces noise. On a confident win the table is shifted, verified,
patched and repacked.
"""
import plistlib, shutil, struct, sys, tempfile, zipfile
from collections import Counter
from pathlib import Path
import P

MIN_VOTES = 8

def main():
    if len(sys.argv) < 2:
        sys.exit("usage: reanchor.py <ipa>")
    src = Path(sys.argv[1])
    with tempfile.TemporaryDirectory() as td:
        with zipfile.ZipFile(src) as z:
            z.extractall(td)
        dylib = Path(td, "Payload/Roblox.app/libgloop.dylib")
        plist = Path(td, "Payload/Roblox.app/Info.plist")
        if not dylib.exists():
            sys.exit("no libgloop.dylib in this IPA")
        buf = bytearray(dylib.read_bytes())
        tr = P.text_range(buf, 0)
        if not tr:
            sys.exit("no __TEXT segment")
        lo, hi = tr[0], tr[0] + tr[1]

        votes, hits = Counter(), {}
        for _layer, off, expect, _repl in P.PATCHES:
            pat = struct.pack("<I", expect)
            found, i = [], buf.find(pat, lo, hi)
            while i != -1 and len(found) < 64:
                found.append(i)
                i = buf.find(pat, i + 1, hi)
            hits[off] = found
            for f in found:
                votes[f - off] += 1

        if not votes:
            sys.exit("no anchor word occurs in __TEXT at all - recompile, not a shift")
        print("top candidate shifts:")
        for d, n in votes.most_common(10):
            print(f"  {d:+#x}  {n} anchor(s)")

        best, n = votes.most_common(1)[0]
        if n < MIN_VOTES:
            print(f"\nweak: best {best:+#x} on only {n}, threshold {MIN_VOTES}")
            for off, found in hits.items():
                if found:
                    print(f"  {off:#09x} -> {[hex(x) for x in found[:5]]}")
            sys.exit("\nnot confident - paste this and stop")

        print(f"\nusing shift {best:+#x} ({n} anchors agree)")
        ok = miss = 0
        for _layer, off, expect, repl in P.PATCHES:
            a = off + best
            if P.rd32(buf, a) != expect:
                miss += 1
                continue
            P.wr32(buf, a, repl(a) if callable(repl) else repl)
            ok += 1
        print(f"applied {ok}, missed {miss}")
        if miss > len(P.PATCHES) // 5:
            sys.exit("too many misses after shift - not uniform, stop here")

        for soff, words in P.STUBS.items():
            ca = P.CAVE + best + soff
            if any(P.rd32(buf, ca + 4 * i) for i in range(len(words))):
                print(f"  cave {ca:#x} not zero")
                continue
            for i, w in enumerate(words):
                P.wr32(buf, ca + 4 * i, w)

        dylib.write_bytes(buf)
        if plist.exists():
            pl = plistlib.loads(plist.read_bytes())
            pl["CFBundleDisplayName"] = "Delta Keyless"
            pl["CFBundleName"] = "Delta Keyless"
            plist.write_bytes(plistlib.dumps(pl, fmt=plistlib.FMT_BINARY))
        shutil.rmtree(Path(td, "Payload/Roblox.app/_CodeSignature"), ignore_errors=True)
        out = src.with_name(src.stem + "_keyless.ipa")
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            for p in Path(td, "Payload").rglob("*"):
                z.write(p, p.relative_to(td))
        print(f"\nwrote {out}")

if __name__ == "__main__":
    main()
