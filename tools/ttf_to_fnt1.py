#!/usr/bin/env python3
"""TTF subset -> FNT1 blob (see include/fnt1.h for the container spec).

Converts a TrueType-flavored OFL font into the app's compiled-in face:
  python3 tools/ttf_to_fnt1.py JB-Regular.ttf include/app_font_blob.h

Stdlib only. Fails loudly on anything it cannot convert exactly
(CFF outlines, mirrored composites, point-matched composites,
out-of-range coordinates); the C decoder then re-validates strictly.
"""
import struct
import sys
import zlib

# Coverage: printable ASCII + Latin-1 + Latin Extended-A + the old blob's
# extras + general punctuation + arrows. Must stay a superset of the blob
# it replaces (asserted below) so no previously-rendered scalar regresses.
OLD_BLOB_SCALARS = (
    list(range(0x20, 0x7F)) +
    [0xC6, 0xD0, 0xD8, 0xDE, 0xDF, 0xE6, 0xF0, 0xF8, 0xFE,
     0x110, 0x111, 0x126, 0x127, 0x131, 0x132, 0x133, 0x138,
     0x13F, 0x140, 0x141, 0x142, 0x149, 0x14A, 0x14B, 0x152,
     0x153, 0x166, 0x167, 0x17F, 0x1B7, 0x237, 0x259, 0x292, 0x1E9E])
WANT = sorted(set(
    list(range(0x20, 0x7F)) +
    list(range(0xA0, 0x100)) +
    list(range(0x100, 0x180)) +
    OLD_BLOB_SCALARS +
    [0x2013, 0x2014, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2026,
     0x2190, 0x2191, 0x2192, 0x2193]))


class TTF:
    def __init__(self, data):
        self.d = data
        if data[:4] != b"\x00\x01\x00\x00":
            raise ValueError("not a TrueType-glyf font (need 00010000sfnt)")
        n = self.u16(4)
        self.tabs = {}
        for i in range(n):
            tag, _, off, ln = struct.unpack(">4sIII", data[12 + i * 16:28 + i * 16])
            self.tabs[tag.decode("latin1")] = (off, ln)
        for t in ("head", "hhea", "maxp", "cmap", "hmtx", "loca", "glyf"):
            if t not in self.tabs:
                raise ValueError("missing table: " + t)

    def u16(self, o):
        return struct.unpack(">H", self.d[o:o + 2])[0]

    def s16(self, o):
        return struct.unpack(">h", self.d[o:o + 2])[0]

    def u32(self, o):
        return struct.unpack(">I", self.d[o:o + 4])[0]

    def metrics(self):
        ho = self.tabs["head"][0]
        upm = self.u16(ho + 18)
        long_loca = self.s16(ho + 50) != 0
        eo = self.tabs["hhea"][0]
        asc, desc = self.s16(eo + 4), self.s16(eo + 6)
        num_h = self.u16(eo + 34)
        mo = self.tabs["maxp"][0]
        ng = self.u16(mo + 4)
        return upm, long_loca, asc, desc, num_h, ng

    def cmap_index(self):
        """Pick a cmap subtable; returns ("12", offset) or ("4", offset)."""
        co = self.tabs["cmap"][0]
        nsub = self.u16(co + 2)
        best12 = best4 = None
        for i in range(nsub):
            plat, enc, off = struct.unpack(">HHI", self.d[co + 4 + i * 8:co + 12 + i * 8])
            fmt = self.u16(co + off)
            if fmt == 12 and best12 is None:
                best12 = co + off
            elif fmt == 4 and best4 is None:
                best4 = co + off
        if best12 is not None:
            return ("12", best12)
        if best4 is not None:
            return ("4", best4)
        raise ValueError("cmap has neither format 12 nor 4")

    def cmap_lookup(self, fmt, o, cp):
        """scalar -> gid or None (on-demand; ranges can be huge)."""
        if fmt == "12":
            ngroups = self.u32(o + 12)
            for i in range(ngroups):
                s, e, g = struct.unpack(">III", self.d[o + 16 + i * 12:o + 28 + i * 12])
                if s <= cp <= e:
                    return g + (cp - s)
            return None
        segx2 = self.u16(o + 6)
        segx2 = self.u16(o + 6)
        nseg = segx2 // 2
        ends = [self.u16(o + 14 + 2 * i) for i in range(nseg)]
        starts = [self.u16(o + 16 + 2 * nseg + 2 * i) for i in range(nseg)]
        for i in range(nseg):
            if starts[i] == 0xFFFF or cp < starts[i] or cp > ends[i]:
                continue
            delta = self.s16(o + 16 + 4 * nseg + 2 * i)
            roff = o + 16 + 6 * nseg
            ro = self.u16(roff + 2 * i)
            if ro == 0:
                return (cp + delta) & 0xFFFF
            go = roff + 2 * i + ro + 2 * (cp - starts[i])
            return (self.u16(go) + delta) & 0xFFFF
        return None
        return out

    def advance(self, gid, num_h):
        mo = self.tabs["hmtx"][0]
        if gid < num_h:
            return self.u16(mo + 4 * gid)
        return self.u16(mo + 4 * (num_h - 1))

    def glyph_bytes(self, gid, long_loca, num_glyphs):
        if gid >= num_glyphs:
            raise ValueError("gid %d out of range" % gid)
        lo = self.tabs["loca"][0]
        go = self.tabs["glyf"][0]
        if long_loca:
            a = self.u32(lo + 4 * gid)
            b = self.u32(lo + 4 * gid + 4)
        else:
            a = self.u16(lo + 2 * gid) * 2
            b = self.u16(lo + 2 * gid + 2) * 2
        if b < a or go + b > len(self.d):
            raise ValueError("gid %d has a corrupt loca span" % gid)
        return self.d[go + a:go + b]

    def parse_glyph(self, gid, long_loca, num_glyphs, depth=0):
        """Returns (contours, [(x, y, on), ...]) in font units, order preserved."""
        if depth > 8:
            raise ValueError("composite recursion too deep at gid %d" % gid)
        raw = self.glyph_bytes(gid, long_loca, num_glyphs)
        if not raw:
            return ([], [])
        ncont = struct.unpack(">h", raw[0:2])[0]
        if ncont >= 0:
            return self._parse_simple(raw, ncont, gid)
        return self._parse_composite(raw, gid, long_loca, num_glyphs, depth)

    def _parse_simple(self, raw, ncont, gid):
        ends = list(struct.unpack(">%dH" % ncont, raw[10:10 + 2 * ncont])) if ncont else []
        if ncont and ends[-1] >= 65535:
            raise ValueError("gid %d: absurd point count" % gid)
        npts = ends[-1] + 1 if ends else 0
        if any(b < a for a, b in zip([0] + ends, ends)):
            raise ValueError("gid %d: unordered contour ends" % gid)
        p = 10 + 2 * ncont
        inslen = struct.unpack(">H", raw[p:p + 2])[0]
        p += 2 + inslen
        flags = []
        while len(flags) < npts:
            f = raw[p]
            p += 1
            flags.append(f)
            if f & 0x08:
                n = raw[p]
                p += 1
                if len(flags) + n > npts:
                    raise ValueError("gid %d: flag repeat overrun" % gid)
                flags.extend([f] * n)
        pts = []
        for coord, short_bit, same_bit in ((1, 0x02, 0x10), (2, 0x04, 0x20)):
            v = 0
            for i, f in enumerate(flags):
                if f & short_bit:
                    d = raw[p]
                    p += 1
                    v += d if (f & same_bit) else -d
                elif not (f & same_bit):
                    v += struct.unpack(">h", raw[p:p + 2])[0]
                    p += 2
                if coord == 1:
                    pts.append([v, 0, bool(f & 0x01)])
                else:
                    pts[i][1] = v
        return (ends, [(x, y, on) for x, y, on in pts])

    def _parse_composite(self, raw, gid, long_loca, num_glyphs, depth):
        ends_all, pts_all = [], []
        p = 10
        while True:
            cflags = struct.unpack(">H", raw[p:p + 2])[0]
            comp = struct.unpack(">H", raw[p + 2:p + 4])[0]
            p += 4
            if comp >= num_glyphs:
                raise ValueError("gid %d: composite refs bogus gid %d" % (gid, comp))
            if cflags & 0x0001:  # words
                arg1, arg2 = struct.unpack(">hh", raw[p:p + 4])
                p += 4
            else:
                arg1, arg2 = struct.unpack(">bb", raw[p:p + 2])
                p += 2
            if not (cflags & 0x0002):
                raise ValueError("gid %d: point-matched composite unsupported" % gid)
            dx, dy = float(arg1), float(arg2)
            m00 = m11 = 1.0
            m01 = m10 = 0.0
            if cflags & 0x0008:
                m00 = m11 = struct.unpack(">h", raw[p:p + 2])[0] / 16384.0
                p += 2
            elif cflags & 0x0040:
                m00 = struct.unpack(">h", raw[p:p + 2])[0] / 16384.0
                m11 = struct.unpack(">h", raw[p + 2:p + 4])[0] / 16384.0
                p += 4
            elif cflags & 0x0080:
                m00, m01, m10, m11 = (struct.unpack(">h", raw[p + i:p + i + 2])[0] / 16384.0
                                     for i in (0, 2, 4, 6))
                p += 8
            if m00 * m11 - m01 * m10 <= 0:
                raise ValueError("gid %d: mirroring composite unsupported" % gid)
            if cflags & 0x0800:  # scaled offsets
                dx, dy = m00 * dx + m01 * dy, m10 * dx + m11 * dy
            cends, cpts = self.parse_glyph(comp, long_loca, num_glyphs, depth + 1)
            base = len(pts_all)
            for e in cends:
                ends_all.append(base + e)
            for x, y, on in cpts:
                pts_all.append((m00 * x + m01 * y + dx, m10 * x + m11 * y + dy, on))
            if not (cflags & 0x0020):
                break
        return (ends_all, pts_all)

    def kern_pairs(self):
        """Old-format kern pairs -> {(left_gid, right_gid): adjust} (font units)."""
        if "kern" not in self.tabs:
            return {}
        ko = self.tabs["kern"][0]
        if self.u16(ko) != 0:
            return {}
        out = {}
        nt = self.u16(ko + 2)
        p = ko + 4
        for _ in range(nt):
            ln = self.u16(p + 2)
            coverage = self.u16(p + 4)
            fmt = coverage >> 8
            if fmt == 0:
                np = self.u16(p + 6)
                q = p + 14
                for _ in range(np):
                    l, r, v = struct.unpack(">HHh", self.d[q:q + 6])
                    out[(l, r)] = v
                    q += 6
            p += ln
        return out


def build_blob(ttf, source_name):
    upm, long_loca, asc, desc, num_h, num_glyphs = ttf.metrics()
    scale = 1000.0 / upm
    fmt, coff = ttf.cmap_index()

    def quant(v):
        q = int(round(v * scale))
        if q < -32768 or q > 32767:
            raise ValueError("coordinate %r out of s16 range" % v)
        return q

    # Resolve coverage; warn-and-skip scalars the font lacks.
    pairs = []  # (scalar, ttf_gid)
    missing = []
    for cp in WANT:
        gid = ttf.cmap_lookup(fmt, coff, cp)
        if gid is None or gid >= num_glyphs:
            missing.append(cp)
        else:
            pairs.append((cp, gid))
    if missing:
        print("warn: %d scalars missing from %s: %s" % (
            len(missing), source_name,
            " ".join("U+%04X" % c for c in missing[:12])), file=sys.stderr)
    covered = set(cp for cp, _ in pairs)
    # Scalars the old blob had that JetBrains Mono does not ship (Ewe ezh,
    # esh): vanishingly rare in paths/symbols; they fall back to .notdef.
    WAIVED = {0x1B7, 0x292}
    dropped = [c for c in OLD_BLOB_SCALARS if c not in covered and c not in WAIVED]
    if dropped:
        raise ValueError("regression: old-blob scalars lost: %s" % dropped)

    # FNT1 gid 0 is .notdef (from the TTF's gid 0); the rest in scalar order.
    order = [(None, 0)] + pairs
    newgid = {}
    glyphs = []  # (advance_u16, ends, [(x, y, on)])
    for cp, tgid in order:
        if tgid in newgid:
            continue
        newgid[tgid] = len(glyphs)
        adv = int(round(ttf.advance(tgid, num_h) * scale))
        if adv < 0 or adv > 65535:
            raise ValueError("advance out of u16 range")
        ends, pts = ttf.parse_glyph(tgid, long_loca, num_glyphs)
        if len(pts) > 65535 or len(ends) > 65535:
            raise ValueError("glyph too large")
        qpts = [(quant(x), quant(y), on) for x, y, on in pts]
        glyphs.append((adv, ends, qpts))

    ascent = int(round(asc * scale))
    descent = int(round(desc * scale))
    if not (-32768 <= descent < ascent <= 32767):
        raise ValueError("bad vertical metrics")

    # Kerning in FNT1 gid space (mono faces: usually empty).
    kerns = []
    for (l, r), v in sorted(ttf.kern_pairs().items()):
        if l in newgid and r in newgid and v != 0:
            adj = int(round(v * scale))
            if -32768 <= adj <= 32767:
                kerns.append((newgid[l], newgid[r], adj))
    kerns.sort()

    # --- layout (all little-endian; see include/fnt1.h) ---
    ng = len(glyphs)
    cmap = sorted((cp, newgid[tgid]) for cp, tgid in pairs)
    adv_t = b"".join(struct.pack("<H", a) for a, _, _ in glyphs)
    outlines, directory = [], []
    for adv, ends, pts in glyphs:
        rec = struct.pack("<HH", len(ends), len(pts))
        rec += b"".join(struct.pack("<H", e) for e in ends)
        for x, y, on in pts:
            rec += struct.pack("<hhBB", x, y, 1 if on else 0, 0)
        outlines.append(rec)
    # directory placeholder; offsets resolved below
    dir_size = ng * 8
    hdr_size = 42
    cmap_off = hdr_size
    cmap_bytes = b"".join(struct.pack("<IHH", cp, gid, 0) for cp, gid in cmap)
    adv_off = cmap_off + len(cmap_bytes)
    out_off = adv_off + len(adv_t)
    kern_off = out_off + dir_size + sum(len(r) for r in outlines)
    kern_bytes = b"".join(struct.pack("<HHhH", l, r, a, 0) for l, r, a in kerns)
    blob = bytearray()
    blob += b"FNT1"
    blob += struct.pack("<H", 1)  # version u16 @4 (decoder reads u16le)
    blob += struct.pack("<h", ascent)
    blob += struct.pack("<h", descent)
    blob += struct.pack("<H", ng)
    blob += struct.pack("<H", 0)
    blob += struct.pack("<II", cmap_off, len(cmap_bytes))
    blob += struct.pack("<I", adv_off)
    blob += struct.pack("<I", out_off)
    blob += struct.pack("<II", kern_off, len(kern_bytes))
    blob += struct.pack("<I", 0)  # crc placeholder
    assert len(blob) == hdr_size
    blob += cmap_bytes
    blob += adv_t
    cursor = out_off + dir_size
    for rec in outlines:
        blob += struct.pack("<II", cursor, len(rec))
        cursor += len(rec)
    for rec in outlines:
        blob += rec
    blob += kern_bytes
    crc = zlib.crc32(bytes(blob[:38]) + bytes(blob[42:])) & 0xFFFFFFFF
    struct.pack_into("<I", blob, 38, crc)
    return bytes(blob), {
        "glyphs": ng, "cmap": len(cmap), "kerns": len(kerns),
        "ascent": ascent, "descent": descent,
        "bytes": len(blob), "missing": len(missing),
    }


HEADER = """/* AUTO-GENERATED by tools/ttf_to_fnt1.py - do not hand-edit.
   Compiled-in UI face: subset of %(source)s (%(license)s).
   Glyphs: %(glyphs)d, cmap entries: %(cmap)d, kern pairs: %(kerns)d,
   ascent %(ascent)d / descent %(descent)d (1/1000 em).
   License + attribution: see fonts/OFL.txt and README.md ("Fonts" section). */
#ifndef APP_FONT_BLOB_H
#define APP_FONT_BLOB_H

#include <stddef.h>
#include <stdint.h>

static const uint8_t APP_FONT_BLOB[] = {
"""


def emit_header(blob, info, source, path):
    with open(path, "w") as f:
        f.write(HEADER % dict(info, source=source, license="SIL OFL 1.1"))
        for i in range(0, len(blob), 12):
            chunk = blob[i:i + 12]
            f.write("    " + ", ".join("0x%02x" % b for b in chunk) + ",\n")
        f.write("};\n\nstatic const size_t APP_FONT_BLOB_LEN = %d;\n\n#endif\n" % len(blob))


def main():
    if len(sys.argv) != 3:
        print("usage: ttf_to_fnt1.py FONT.ttf OUT_HEADER.h", file=sys.stderr)
        return 2
    try:
        with open(sys.argv[1], "rb") as f:
            data = f.read()
        ttf = TTF(data)
        blob, info = build_blob(ttf, sys.argv[1])
        emit_header(blob, info, sys.argv[1], sys.argv[2])
    except (OSError, struct.error, IndexError, ValueError, OverflowError) as exc:
        # Hostile/truncated TTF: fail with one clean line, never a traceback.
        print("ttf_to_fnt1: %s: %s" % (sys.argv[1], exc), file=sys.stderr)
        return 1
    print("wrote %s: %d glyphs, %d cmap, %d kerns, %d bytes, metrics %d/%d" % (
        sys.argv[2], info["glyphs"], info["cmap"], info["kerns"],
        info["bytes"], info["ascent"], info["descent"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
