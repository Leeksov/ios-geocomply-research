#!/usr/bin/env python3
# Piecewise static analysis of GCGeoPacketBuilder -[gCHo20Xj gG5t7Q3sy]
# 0x5fffcc..0x646040 (~286 KB). Walk deflattened bytes with capstone; resolve
# adrp/adr + add/ldr address formation; map referenced addresses to strings
# (cstring/cfstring/ustring/objc_methname) or runtime-decrypted selectors/strings.
import json, sys, struct, os
sys.path.insert(0, "/Users/leeksov/Desktop/mvg")
from mvgdeob.macho import MachO
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

BIN = "/Users/leeksov/Desktop/mvg/out/geo_iter2/GeoComplySDK.deob"
START, END = 0x5fffcc, 0x646040
RE = "/Users/leeksov/Desktop/mvg/re/geo"

m = MachO(BIN)
secs = []
for seg in m.segments:
    for (sn, a, sz, off) in seg.sections:
        secs.append((a, a + sz, sn))

def sect_of(a):
    for s, e, n in secs:
        if s <= a < e:
            return n
    return None

def rd(a, n):
    try:
        return m.read(a, n)
    except Exception:
        try:
            fo = m.file_offset(a); return m.raw[fo:fo+n]
        except Exception:
            return b""

def cstr(a, maxn=200):
    b = rd(a, maxn)
    if not b:
        return None
    i = b.find(b"\x00")
    s = b[:i if i >= 0 else maxn]
    try:
        t = s.decode("utf-8")
    except Exception:
        try: t = s.decode("latin1")
        except Exception: return None
    if not t:
        return None
    printable = sum(1 for c in t if 0x20 <= ord(c) < 0x7f or c in "\t\n")
    return t if printable >= len(t) * 0.8 else None

dec = {}
for p in ("geo_decrypted_strings.json", "../geo_strings.json",
          "arch_tools/pool_strings.json", "protocol_tools/geo_decrypted_strings.json"):
    fp = os.path.join(RE, p)
    if not os.path.exists(fp):
        continue
    try:
        j = json.load(open(fp))
    except Exception:
        continue
    if isinstance(j, dict):
        for k, v in j.items():
            try:
                key = int(k, 16) if isinstance(k, str) else int(k)
            except Exception:
                continue
            txt = v if isinstance(v, str) else (v.get("text") if isinstance(v, dict) else None)
            if txt:
                dec[key] = txt
    elif isinstance(j, list):
        for e in j:
            if isinstance(e, dict) and "addr" in e and e.get("text"):
                try: dec[int(str(e["addr"]), 16)] = e["text"]
                except Exception: pass

def resolve_str(a):
    if a in dec:
        return ("dec", dec[a])
    n = sect_of(a)
    if n in ("__cstring", "__objc_methname", "__objc_classname", "__objc_methtype", "__ustring"):
        t = cstr(a); return ("str", t) if t else None
    if n == "__cfstring":
        try:
            ptr = struct.unpack_from("<Q", rd(a + 0x10, 8), 0)[0]
            t = cstr(ptr); return ("cfstr", t) if t else None
        except Exception:
            return None
    return None

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
code = bytes(m.read(START, END - START))
pagebase = {}
refs = []
calls = {}
ninsn = 0
for ins in md.disasm(code, START):
    ninsn += 1
    mn = ins.mnemonic
    op = ins.op_str
    if mn == "adrp":
        try:
            r, imm = op.split(", "); pagebase[r] = int(imm.lstrip("#"), 0)
        except Exception: pass
    elif mn == "adr":
        try:
            r, imm = op.split(", "); a = int(imm.lstrip("#"), 0); pagebase[r] = a
            rs = resolve_str(a)
            if rs: refs.append((ins.address, "adr:" + rs[0], rs[1]))
        except Exception: pass
    elif mn == "add":
        parts = op.split(", ")
        if len(parts) == 3 and parts[1] in pagebase and parts[2].startswith("#"):
            try:
                a = pagebase[parts[1]] + int(parts[2][1:], 0)
                pagebase[parts[0]] = a
                rs = resolve_str(a)
                if rs: refs.append((ins.address, "add:" + rs[0], rs[1]))
            except Exception: pass
    elif mn == "ldr" and "[" in op:
        try:
            dst = op.split(",")[0].strip()
            inside = op[op.index("[") + 1:op.index("]")]
            ip = inside.split(", ")
            base = ip[0]
            off = int(ip[1][1:], 0) if len(ip) > 1 and ip[1].startswith("#") else 0
            if base in pagebase:
                slot = pagebase[base] + off
                rs = None
                try:
                    ptr = struct.unpack_from("<Q", rd(slot, 8), 0)[0]
                    rs = resolve_str(ptr)
                except Exception:
                    pass
                if not rs:
                    rs = resolve_str(slot)
                if rs: refs.append((ins.address, "ldr:" + rs[0], rs[1]))
            pagebase.pop(dst, None)
        except Exception: pass
    elif mn == "bl":
        try:
            t = int(op.lstrip("#"), 0); calls[t] = calls.get(t, 0) + 1
        except Exception: pass

json.dump({"func": "0x5fffcc-0x646040", "size": END - START, "insns": ninsn,
           "n_refs": len(refs),
           "refs": [{"pc": hex(pc), "kind": k, "text": t} for pc, k, t in refs],
           "calls": [[hex(a), c] for a, c in sorted(calls.items(), key=lambda x: -x[1])[:80]]},
          open(os.path.join(RE, "builder_refs.json"), "w"), indent=1)

texts = [t for _, _, t in refs if t]
print("insns:", ninsn, " refs:", len(refs), " unique:", len(set(texts)), " bl targets:", len(calls))
print("\n=== referenced strings/selectors (unique, in order, first 150) ===")
for t in list(dict.fromkeys(texts))[:150]:
    print("  ", repr(t))
