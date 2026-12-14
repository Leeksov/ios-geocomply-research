"""Post-process idaq decompile output: resolve decrypted pool strings (sel_registerName(&byte_X)),
translate obfuscated selectors/classes via maps.json, strip iXGuard lazy-decrypt guard blocks."""
import json, re, sys
S = sys.argv[1]; res = json.load(open(sys.argv[2]))
pool = {int(k, 16): v for k, v in json.load(open(f"{S}/poolstrs.json")).items()}
maps = json.load(open(f"{S}/maps.json")); sel = maps["selectors"]
rev = {v["renamed"]: k for k, v in maps["classes"].items()}
def tr_sel(s):
    if s in sel: return f"{s}/*{sel[s]}*/"
    return s
def rep_sym(m):
    a = int(m.group(2), 16)
    if a in pool: return '@"' + tr_sel(pool[a]) + '"'
    return m.group(0)
GUARD = re.compile(r'  do\n  \{\n    while \( 1 \)\n    \{\n      v\d+ = __ldaxr\(\(unsigned int \*\)&dword_\w+\);\n.*?atomic_store\(0, \(unsigned int \*\)&dword_\w+\);\n', re.S)
for r in res:
    t = r.get("res", {}).get("text")
    if not t: print("ERR", r.get("req"), r.get("res"), r.get("error")); continue
    t = GUARD.sub("", t)
    t = re.sub(r'sel_registerName\(\(const char \*\)&?(\w+)\)', r'sel_registerName(\1)', t)
    t = re.sub(r'&?\b(byte|word|dword|qword|unk|stru|xmmword|asc)_([0-9A-F]{5,})\b', rep_sym, t)
    t = re.sub(r'sel_registerName\((@"[^"]*")\)', r'\1', t)
    t = re.sub(r'OBJC_CLASS_\$_(\w+)', lambda m: m.group(1) + (f"/*{rev[m.group(1)]}*/" if m.group(1) in rev else ""), t)
    t = re.sub(r'\[(i5TgNxcJ1c6w|\w+) (\w+:?[\w:]*)\]', lambda m: f"[{m.group(1)} {tr_sel(m.group(2))}]", t, count=1)
    t = re.sub(r'\n\s*\n', '\n', t)
    print("=" * 100); print(t)
