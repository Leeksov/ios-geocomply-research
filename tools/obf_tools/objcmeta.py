"""Parse ObjC metadata of GeoComplySDK + per-method API fingerprint (selectors, classes, imports, cfstrings).
usage: objcmeta.py <binary> <ida_names_o1.json> <out.json>"""
import sys, json, struct, re, bisect, collections
sys.path.insert(0, "/Users/leeksov/Desktop/mvg")
from mvgdeob.macho import MachO
import capstone
from capstone import arm64_const as A

m = MachO(sys.argv[1])
names = json.load(open(sys.argv[2]))[0]["res"]
ida = {int(a, 16): n for a, n in names}
DEC = {int(k, 16): v for k, v in json.load(open(sys.argv[4])).items()}

def sec(seg, s):
    try:
        _, a, n, _ = m.section(seg, s)
        return a, a + n
    except KeyError:
        return (0, 0)
SECS = {}
for s in m.segments:
    for sn, a, n, _ in s.sections:
        SECS[(s.name, sn)] = (a, a + n)
def in_sec(a, name):
    return any(lo <= a < hi for (sg, sn), (lo, hi) in SECS.items() if sn == name)

def ptr(a):
    v = m.u64(a)
    return v & 0x7FFFFFFFFFF if m.import_name(v) is None else v
def cstr(a):
    if not a or m.seg_of(a) is None:
        return None
    b = m.read(a, 256)
    return b.split(b"\0")[0].decode("utf-8", "replace")

def imp_name(v):
    n = m.import_name(v)
    return n

def methods(ml, meta=False):
    out = []
    if not ml:
        return out
    entsize_flags, count = struct.unpack("<II", m.read(ml, 8))
    entsize = entsize_flags & 0xFFFC
    rel = entsize_flags & 0x80000000
    for i in range(count):
        e = ml + 8 + i * entsize
        if rel:
            n, t, imp = struct.unpack("<iii", m.read(e, 12))
            selref = e + n
            sel = cstr(ptr(selref)) if in_sec(selref, "__objc_selrefs") else cstr(selref)
            out.append({"sel": sel, "types": cstr(e + 4 + t), "imp": (e + 8 + imp) if imp else 0})
        else:
            out.append({"sel": cstr(ptr(e)), "types": cstr(ptr(e + 8)), "imp": ptr(e + 16)})
    return out

def protos(pl):
    out = []
    if not pl:
        return out
    n = m.u64(pl)
    for i in range(n):
        p = ptr(pl + 8 + 8 * i)
        out.append(cstr(ptr(p + 8)))
    return out

def ivars(il):
    out = []
    if not il:
        return out
    es, n = struct.unpack("<II", m.read(il, 8))
    for i in range(n):
        e = il + 8 + i * es
        out.append({"name": cstr(ptr(e + 8)), "type": cstr(ptr(e + 16))})
    return out

def props(pl):
    out = []
    if not pl:
        return out
    es, n = struct.unpack("<II", m.read(pl, 8))
    for i in range(n):
        e = pl + 8 + i * es
        out.append({"name": cstr(ptr(e)), "attr": cstr(ptr(e + 8))})
    return out

def clsname(v):
    if v == 0:
        return None
    n = imp_name(v)
    if n:
        return n.replace("_OBJC_CLASS_$_", "")
    try:
        ro = ptr(v + 32) & ~7
        return cstr(ptr(ro + 24))
    except Exception:
        return hex(v)

classes = []
lo, hi = SECS.get(("__DATA_CONST", "__objc_classlist"), SECS.get(("__DATA", "__objc_classlist"), (0, 0)))
for a in range(lo, hi, 8):
    c = ptr(a)
    meta = ptr(c)
    sup = m.u64(c + 8)
    ro = ptr(c + 32) & ~7
    mro = ptr(meta + 32) & ~7
    flags, = struct.unpack("<I", m.read(ro, 4))
    name = cstr(ptr(ro + 24))
    classes.append({"name": name, "addr": c, "super": clsname(sup if imp_name(sup) else ptr(c + 8)),
                    "protocols": protos(ptr(ro + 40)), "ivars": ivars(ptr(ro + 48)), "props": props(ptr(ro + 64)),
                    "imethods": methods(ptr(ro + 32)), "cmethods": methods(ptr(mro + 32))})
cats = []
for key in [("__DATA_CONST", "__objc_catlist"), ("__DATA", "__objc_catlist")]:
    lo, hi = SECS.get(key, (0, 0))
    for a in range(lo, hi, 8):
        c = ptr(a)
        cats.append({"name": cstr(ptr(c)), "cls": clsname(m.u64(c + 8) if imp_name(m.u64(c + 8)) else ptr(c + 8)),
                     "imethods": methods(ptr(c + 16)), "cmethods": methods(ptr(c + 24)), "protocols": protos(ptr(c + 32))})
# protocol list
plist = []
for key in [("__DATA_CONST", "__objc_protolist"), ("__DATA", "__objc_protolist")]:
    lo, hi = SECS.get(key, (0, 0))
    for a in range(lo, hi, 8):
        p = ptr(a)
        plist.append({"name": cstr(ptr(p + 8)), "inherits": protos(ptr(p + 16)),
                      "methods": [x["sel"] for x in methods(ptr(p + 24)) + methods(ptr(p + 40))]})

# ---- API fingerprint of each method body
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
md.detail = True
fstarts = sorted(int(a, 16) for a, n in names if m.in_text(int(a, 16)))
def body_end(a):
    i = bisect.bisect_right(fstarts, a)
    return fstarts[i] if i < len(fstarts) else a + 0x400
def fingerprint(a, cap=0x30000):
    end = min(body_end(a), a + cap)
    sels, cls_, imps, cfs, strs = collections.Counter(), collections.Counter(), collections.Counter(), [], []
    dstr = []
    regs = {}
    code = m.read(a, end - a)
    for ins in md.disasm(code, a):
        if ins.id == A.ARM64_INS_ADRP:
            regs[ins.operands[0].reg] = ins.operands[1].imm
            continue
        if ins.id in (A.ARM64_INS_ADD, A.ARM64_INS_LDR) and len(ins.operands) >= 2:
            if ins.id == A.ARM64_INS_ADD and ins.operands[1].type == A.ARM64_OP_REG and ins.operands[1].reg in regs \
                    and len(ins.operands) == 3 and ins.operands[2].type == A.ARM64_OP_IMM:
                t = regs[ins.operands[1].reg] + ins.operands[2].imm
            elif ins.id == A.ARM64_INS_LDR and ins.operands[1].type == A.ARM64_OP_MEM and ins.operands[1].mem.base in regs:
                t = regs[ins.operands[1].mem.base] + ins.operands[1].mem.disp
            else:
                continue
            nm = ida.get(t, "")
            if in_sec(t, "__objc_selrefs"):
                sels[cstr(ptr(t))] += 1
            elif in_sec(t, "__objc_classrefs"):
                cls_[clsname(m.u64(t) if imp_name(m.u64(t)) else ptr(t))] += 1
            elif in_sec(t, "__cfstring"):
                cfs.append(cstr(ptr(t + 16)))
            elif t in DEC:
                dstr.append(DEC[t])
            elif in_sec(t, "__cstring"):
                strs.append(cstr(t))
            continue
        if ins.id == A.ARM64_INS_BL or (ins.id == A.ARM64_INS_B and ins.operands[0].type == A.ARM64_OP_IMM):
            t = ins.operands[0].imm
            nm = ida.get(t)
            if nm and (in_sec(t, "__stubs") or in_sec(t, "__auth_stubs") or in_sec(t, "__objc_stubs")):
                imps[nm] += 1
    return {"sels": dict(sels), "classes": dict(cls_), "imports": dict(imps), "cfstrings": cfs[:60], "cstrings": [x for x in strs if x and x.isprintable()][:40], "dec": list(dict.fromkeys(dstr))[:120]}

for c in classes:
    for kind in ("imethods", "cmethods"):
        for mt in c[kind]:
            if mt["imp"]:
                mt["fp"] = fingerprint(mt["imp"])
for c in cats:
    for kind in ("imethods", "cmethods"):
        for mt in c[kind]:
            if mt["imp"]:
                mt["fp"] = fingerprint(mt["imp"])
json.dump({"classes": classes, "categories": cats, "protocols": plist}, open(sys.argv[3], "w"), indent=1)
print(len(classes), len(cats), len(plist))
