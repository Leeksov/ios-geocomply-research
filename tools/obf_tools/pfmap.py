import json,re,bisect,sys,collections
sys.path.insert(0,"/Users/leeksov/Desktop/mvg")
from mvgdeob.macho import MachO
from mvgdeob.cfg import CFG
S=sys.argv[1]
m=MachO("/Users/leeksov/Desktop/mvg/samples/geo/GeoComplySDK_deflat"); cfg=CFG(m)
names=json.load(open(S+'/o1.json'))[0]['res']; N={int(a,16):n for a,n in names}
o=json.load(open(S+'/objc.json'))
imp={}; impcls={}
for c in o['classes']:
    for k,p in (('imethods','-'),('cmethods','+')):
        for mt in c[k]:
            imp[mt['imp']]=(p,c['name'],mt['sel'])
fst=sorted(set(a for a in N if m.in_text(a))|set(imp))
def owner(a):
    i=bisect.bisect_right(fst,a)-1; return fst[i] if i>=0 else None
mp=json.load(open('/Users/leeksov/Desktop/mvg/out/geo_iter/GeoComplySDK.mvgmap.json'))
into=collections.defaultdict(list)
for b in mp['br']:
    if b['kind']=='direct': into[b['target']].append(b['pc'])
for b in mp['blr']:
    if b['kind']=='call': into[b['target']].append(b['pc'])
for a,cs in cfg.callers.items(): into[a]+=cs
d=json.load(open('/Users/leeksov/Desktop/mvg/re/geo_strings.json'))
pf=[s for s in d['strings'] if re.match(r'^[-+]\[[A-Za-z_0-9]+(\([A-Za-z_0-9]*\))? [^\]]+\]',s['text'] or '')]
def fname_to_ea(f):
    if f.startswith('sub_'): return int(f[4:],16)
    for a,n in N.items():
        if n==f: return a
    return None
def resolve(a, depth=0):
    """IMP that owns function a (a itself, or reached via direct br/bl/blr from an IMP)"""
    if a in imp: return a
    if depth>3: return None
    for c in into.get(a,[]):
        o_=owner(c)
        if o_ is None: continue
        r=resolve(o_,depth+1)
        if r: return r
    return None
meth={}; blocks={}; unres=[]
for s in pf:
    t=s['text']
    for f in s['xref_funcs']:
        a=fname_to_ea(f)
        if a is None: continue
        if '_block_invoke' in t:
            blocks[a]=t; continue
        r=resolve(a)
        if r is None: unres.append((t,f)); continue
        meth.setdefault(r,set()).add(t)
        if r!=a: blocks.setdefault(a,t+'__body')
cls=collections.defaultdict(collections.Counter)
out=[]
for a,ts in meth.items():
    p,c,sel=imp[a]
    for t in ts:
        mm=re.match(r'^([-+])\[([A-Za-z_0-9]+)(?:\([A-Za-z_0-9]*\))? ([^\]]+)\]',t)
        cls[c][mm.group(2)]+=1
        out.append({'imp':hex(a),'obf':'%s[%s %s]'%(p,c,sel),'orig':t,'kind_match':p==mm.group(1)})
print('methods',len(meth),'blocks',len(blocks),'unresolved',len(unres))
amb={c:dict(v) for c,v in cls.items() if len(v)>1}
print('ambiguous classes',amb)
cm={c:v.most_common(1)[0][0] for c,v in cls.items()}
print(len(cm)); print(sorted(cm.items(),key=lambda x:x[1]))
json.dump({'methods':out,'blocks':{hex(k):v for k,v in blocks.items()},'classes':cm,'ambiguous':amb,'unresolved':unres},open(S+'/pfmap.json','w'),indent=1)
