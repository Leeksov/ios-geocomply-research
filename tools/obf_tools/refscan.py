"""linear adrp/add|ldr reference scan: refscan.py <targets hex,...> ; prints ref site + owning IDA name"""
import sys,json,bisect,struct
sys.path.insert(0,"/Users/leeksov/Desktop/mvg")
from mvgdeob.macho import MachO
m=MachO("/Users/leeksov/Desktop/mvg/samples/geo/GeoComplySDK_deflat")
S=sys.argv[1]
names=json.load(open(S+'/o1.json'))[0]['res']; N={int(a,16):n for a,n in names}
fst=sorted(a for a in N if m.in_text(a))
tg=set(int(x,16) for x in sys.argv[2].split(','))
code=m.read(m.text_start,m.text_end-m.text_start)
W=struct.unpack('<%dI'%(len(code)//4),code)
adrp={}
for i,w in enumerate(W):
    pc=m.text_start+4*i
    if w & 0x9F000000 == 0x90000000:
        imm=((w>>29)&3)|(((w>>5)&0x7FFFF)<<2)
        if imm & (1<<20): imm-=1<<21
        adrp[w&31]=((pc&~0xFFF)+(imm<<12),i)
    elif w & 0xFF800000 == 0x91000000:   # add imm 64
        rn=(w>>5)&31; rd=w&31; imm=(w>>10)&0xFFF
        if (w>>22)&1: imm<<=12
        if rn in adrp and i-adrp[rn][1]<8:
            t=adrp[rn][0]+imm
            if t in tg:
                j=bisect.bisect_right(fst,pc)-1
                print(hex(pc),hex(t),N.get(fst[j]) if j>=0 else '?')
