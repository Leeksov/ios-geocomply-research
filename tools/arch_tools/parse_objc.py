"""Parse `ipsw macho info -o -V` output into JSON (classes, protocols, categories)."""
import re, json, sys
txt = open(sys.argv[1]).read().split("\n")
classes, protos, cats = {}, {}, []
i = 0
cur = None
addr = None
while i < len(txt):
    l = txt[i]
    m = re.match(r'^@interface (\S+) : (\S+)(?: <([^>]*)>)?.*// (0x[0-9a-f]+)', l)
    mc = re.match(r'^@interface (\S+) \((\S+)\)', l)
    mp = re.match(r'^@protocol (\S+)(?: <([^>]*)>)?.*// (0x[0-9a-f]+)', l)
    if m:
        cur = {"name": m[1], "super": m[2], "protocols": [p.strip() for p in (m[3] or "").split(",") if p.strip()],
               "addr": m[4], "ivars": [], "props": [], "cmethods": [], "imethods": []}
        classes[m[1]] = cur
    elif mc:
        cur = {"name": mc[1], "category": mc[2], "props": [], "cmethods": [], "imethods": [], "ivars": []}
        cats.append(cur)
    elif mp:
        cur = {"name": mp[1], "protocols": [p.strip() for p in (mp[2] or "").split(",") if p.strip()],
               "props": [], "cmethods": [], "imethods": [], "ivars": []}
        protos[mp[1]] = cur
    elif l.startswith("@end"):
        cur = None
    elif cur is not None:
        mi = re.match(r'^\s+(.+?)\s*\*?(_\w+);\s+// \+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)', l)
        ma = re.match(r'^// (0x[0-9a-f]+)', l)
        mm = re.match(r'^([+-]) \(([^)]*(?:\([^)]*\))?[^)]*)\)(.*);', l)
        mpr = re.match(r'^@property \(([^)]*)\) (.+?)(\w+);', l)
        if mi:
            t = re.sub(r'\s+', ' ', l.split("//")[0].strip().rstrip(";"))
            cur["ivars"].append({"decl": t, "off": mi[4]})
        elif ma:
            addr = ma[1]
        elif mm:
            sel = re.sub(r':\([^)]*(?:\([^)]*\))?[^)]*\)\s*\w+', ':', mm[3]).replace(" ", "")
            (cur["cmethods"] if mm[1] == "+" else cur["imethods"]).append({"sel": sel, "ret": mm[2], "addr": addr})
            addr = None
        elif mpr:
            cur["props"].append({"attrs": mpr[1], "type": mpr[2].strip(), "name": mpr[3]})
    i += 1
json.dump({"classes": classes, "protocols": protos, "categories": cats}, open(sys.argv[2], "w"), indent=1)
print(len(classes), len(protos), len(cats))
