"""Post-process Hex-Rays output: drop iXGuard lazy-decrypt boilerplate, show selectors as @sel,
annotate obfuscated selectors with implementing classes (original names where known)."""
import re, sys, json, glob, collections
S = '/private/tmp/claude-501/-Users-leeksov-Desktop-mvg/3985b9c4-94c0-4c7c-b4fc-7baece09dcf7/scratchpad/'
meth = collections.defaultdict(list)
for l in open(S + 'methods.txt'):
    m = re.match(r'([-+])\[(\w+) (.*)\]', l.strip())
    if m: meth[m.group(3)].append(m.group(1) + m.group(2))
cm = json.load(open(S + 'geo_protocol/classmap.json'))
BOIL = re.compile(r'__ldaxr|__clrex|break;|while \( 1 \)|__stlxr|atomic_store|^\s*do$|if \( v[0-9]+ == 0 \)|^\s*[{}]\s*$')
DEC = re.compile(r'sub_(2EC048|4643AC|5EA23C|4854AC|40A6FC|2A3294)\(|\|= |= -1;$|byte_8BE7D0 = 0|if \(.*(word_|dword_|qword_|byte_)8[0-9A-F]{5}.*(!= 1|== 0|!= 0) \)$|^\s*- *\d+\)?\)? *$|^\s*& 0x?[0-9A-F]+\)\) != 1 \)$|^\s*& 7\) != 1 \)$')
for f in sys.argv[1:]:
    out = []
    for l in open(f):
        if BOIL.search(l) or DEC.search(l): continue
        if re.match(r'^  [\w \*]+; // [wx]\d+$|^  [\w \*\[\]]+; // \[xsp', l): continue
        l = re.sub(r'sel_registerName\(\(const char \*\)&?(?:sel_|s_)(\w+)\)', r'@\1', l)
        l = re.sub(r'sel_registerName\(&?(?:sel_|s_)(\w+)\)', r'@\1', l)
        def ann(m):
            s = m.group(1)
            impl = meth.get(s) or meth.get(s.rstrip('_').replace('_', ':') + ':') or []
            if impl and not re.match(r'^[a-z][a-zA-Z]+$', s):
                return '@%s{%s}' % (s, ','.join(i[0] + cm.get(i[1:], i[1:]) for i in impl[:3]))
            return '@' + s
        l = re.sub(r'@(\w+)', ann, l)
        l = re.sub(r'OBJC_CLASS_\$_(\w+)', lambda m: 'OBJC_CLASS_$_' + m.group(1) + ('{%s}' % cm[m.group(1)] if m.group(1) in cm else ''), l)
        out.append(l)
    open(f.replace('.c', '.cc'), 'w').write(''.join(out))
