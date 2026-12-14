#!/usr/bin/env python3
"""Tiny ObjC-aware Unicorn harness for leaf GeoComplySDK methods (KDF, encoders...).
Models NSData/NSString objects as Python values; objc_msgSend handles a few selectors.
usage (library): from objc_emu import Emu; Emu(bin).call('-[CAARzexzHmLX oTA0onYJ]', b'...')"""
import sys, json, struct, os
sys.path.insert(0, '/Users/leeksov/Desktop/mvg')
from mvgdeob.macho import MachO, IMPORT_BASE
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, UC_HOOK_CODE
from unicorn.arm64_const import *
HERE = os.path.dirname(os.path.abspath(__file__))
X = lambda i: UC_ARM64_REG_X0 + i

class Emu:
    def __init__(self, path='/Users/leeksov/Desktop/mvg/samples/geo/GeoComplySDK_deflat'):
        self.m = MachO(path)
        meta = json.load(open(os.path.join(HERE, 'stubs_methods.json')))
        self.stubs = {v: k for k, v in meta['stubs'].items()}
        self.methods = meta['methods']
        uc = self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        for s in self.m.segments:
            if s.name in ('__PAGEZERO', '__LINKEDIT'): continue
            b = s.vmaddr & ~0x3fff; e = (s.vmaddr + s.vmsize + 0x3fff) & ~0x3fff
            uc.mem_map(b, e - b, UC_PROT_ALL); uc.mem_write(s.vmaddr, bytes(self.m.mem[s.name]))
        self.STACK = 0x70000000; uc.mem_map(self.STACK, 0x200000)
        self.HEAP = 0x60000000; uc.mem_map(self.HEAP, 0x1000000); self.hp = self.HEAP
        self.MAGIC = 0x5f000000; uc.mem_map(self.MAGIC, 0x1000)
        self.objs = {}; self.dlsyms = {}; self.unknown = []
        uc.mem_map(IMPORT_BASE, 0x100000); uc.mem_write(IMPORT_BASE, b'\xc0\x03\x5f\xd6' * 0x40000)  # RET
        lo = min(self.stubs); hi = max(self.stubs) + 12
        uc.hook_add(UC_HOOK_CODE, self._hook, begin=lo, end=hi)

    def alloc(self, n):
        p = self.hp; self.hp += (n + 15) & ~15; return p

    def new(self, val):
        h = self.alloc(64); self.objs[h] = val
        if isinstance(val, (bytes, bytearray)):
            buf = self.alloc(max(1, len(val))); self.uc.mem_write(buf, bytes(val)); self.objs[h] = (bytes(val), buf)
        return h

    def cstr(self, a, n=256):
        b = bytes(self.uc.mem_read(a, n)); return b[:b.index(b'\0')].decode('latin1')

    def _ret(self, v):
        self.uc.reg_write(X(0), v if v is not None else 0)
        self.uc.reg_write(UC_ARM64_REG_PC, self.uc.reg_read(UC_ARM64_REG_X30))

    def _hook(self, uc, addr, size, _):
        name = self.stubs.get(addr)
        if name is None: return
        r = [uc.reg_read(X(i)) for i in range(8)]
        if name in ('_objc_retain', '_objc_autorelease', '_objc_autoreleaseReturnValue', '_objc_retainAutorelease',
                    '_objc_retainAutoreleasedReturnValue', '_objc_retainAutoreleaseReturnValue', '_sel_registerName',
                    '_objc_unsafeClaimAutoreleasedReturnValue'):
            return self._ret(r[0])
        if name == '_objc_release': return self._ret(0)
        if name in ('_objc_alloc', '_objc_alloc_init', '_objc_opt_new'): return self._ret(self.new({'cls': r[0]}))
        if name in ('_memcpy', '___memcpy_chk'):
            uc.mem_write(r[0], bytes(uc.mem_read(r[1], r[2]))); return self._ret(r[0])
        if name == '_objc_msgSend':
            sel = self.cstr(r[1]); o = self.objs.get(r[0])
            if sel == 'length': return self._ret(len(o[0]) if isinstance(o, tuple) else len(o))
            if sel == 'bytes': return self._ret(o[1])
            if sel in ('initWithBytes:length:', 'dataWithBytes:length:'):
                return self._ret(self.new(bytes(uc.mem_read(r[2], r[3]))))
            raise Exception('unhandled selector ' + sel)
        if name == '_dlsym':
            sym = self.cstr(r[1]); a = 0x7e0000000000 + 0x10 * len(self.dlsyms); self.dlsyms[a] = sym
            return self._ret(a)
        if getattr(self, 'lenient', False):
            self.unknown.append(name); return self._ret(0)
        raise Exception('unhandled stub ' + name)

    def call_raw(self, ea, *regs):
        uc = self.uc
        for i, v in enumerate(regs): uc.reg_write(X(i), v)
        uc.reg_write(UC_ARM64_REG_SP, self.STACK + 0x100000); uc.reg_write(UC_ARM64_REG_X30, self.MAGIC)
        uc.emu_start(ea, self.MAGIC, timeout=120_000_000)
        return uc.reg_read(X(0))

    def call(self, method, *args):
        uc = self.uc; ea = self.methods[method]
        regs = [self.new({'self': method}), self.alloc(8)] + [self.new(a) if isinstance(a, (bytes, str)) else a for a in args]
        for i, v in enumerate(regs): uc.reg_write(X(i), v)
        uc.reg_write(UC_ARM64_REG_SP, self.STACK + 0x100000); uc.reg_write(UC_ARM64_REG_X30, self.MAGIC)
        uc.emu_start(ea, self.MAGIC, timeout=30_000_000)
        v = self.objs.get(uc.reg_read(X(0)))
        return v[0] if isinstance(v, tuple) else v

if __name__ == '__main__':
    e = Emu()
    seed = bytes(range(214))
    for meth, s in (('-[CAARzexzHmLX oTA0onYJ]', seed), ('-[SmXatAfJ oTA0onYJ]', seed), ('-[JIN4kff0i oTA0onYJ]', bytes(range(192)))):
        print(meth, e.call(meth, s).hex())
