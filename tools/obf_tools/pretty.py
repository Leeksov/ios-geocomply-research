import json,re,sys
D={int(k,16):v for k,v in json.load(open(sys.argv[2])).items()}
def sub(m):
    a=int(m.group(2),16)
    return repr(D[a]) if a in D else m.group(0)
for r in json.load(open(sys.argv[1])):
    print('=====',r['req']); x=r.get('res')
    t=x.get('text') if isinstance(x,dict) and 'text' in x else json.dumps(x)[:3000]
    t=re.sub(r'\(const char \*\)&?','',t)
    t=re.sub(r'&?(byte|word|dword|qword|unk|asc)_([0-9A-F]+)',sub,t)
    out=[]; skip=0
    lines=t.split('\n')
    i=0
    while i<len(lines):
        l=lines[i]
        if re.search(r'__ldaxr|__clrex|__stlxr|atomic_store|while \( 1 \)|^\s*do$|^\s*break;|^\s*while \( __stlxr|^\s*unsigned int v\d+; // w9|^\s*if \( v\d+ == 0 \)$',l): i+=1; continue
        if re.search(r'sub_(2EC048|4643AC|5EA23C|4854AC|40A6FC|2A3294)\(',l):
            # drop decrypt call + following flag line and surrounding if
            if out and re.search(r'^\s*if \(.*\)$',out[-1]): out.pop()
            if out and out[-1].strip()=='{': out.pop(); 
            if out and re.search(r'^\s*if \(.*\)$',out[-1]): out.pop()
            i+=2
            if i<len(lines) and lines[i].strip()=='}': i+=1
            continue
        if l.strip() in ('{','}') and False: pass
        out.append(l); i+=1
    t='\n'.join(x for x in out if x.strip())
    print(t)
