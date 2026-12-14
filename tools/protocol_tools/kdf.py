"""GeoComply seed->AES-256 key derivations ('algo_ver'), reimplemented from
-[CAARzexzHmLX oTA0onYJ] (2), -[SmXatAfJ oTA0onYJ] (2.1), -[JIN4kff0i oTA0onYJ] (3.0).
Verified against Unicorn emulation of the original methods (objc_emu.py)."""

def _blocks(e):
    return [e[32 * j:32 * j + 32] for j in range(8)]

def _x(*bs):
    out = bytearray(len(bs[0]))
    for b in bs:
        for i, v in enumerate(b): out[i] ^= v
    return out

def _o(*bs):
    out = bytearray(len(bs[0]))
    for b in bs:
        for i, v in enumerate(b): out[i] |= v
    return out

def kdf_v2(seed):            # CAARzexzHmLX, algo_ver 2, seed = 214 random bytes
    assert len(seed) == 214
    e = bytearray(seed) + bytes(42)
    for n in range(214, 256):
        x = n - 213
        e[n] = seed[IDX_V2(x)]
    return bytes(_x(*_blocks(e)))

def kdf_v21(seed):           # SmXatAfJ, algo_ver 2.1, seed = 214 random bytes
    assert len(seed) == 214
    e = bytearray(seed) + bytes(42)
    for n in range(214, 256):
        x = n - 213
        e[n] = seed[(x * x * x) % 214]
    b = _blocks(e)
    return bytes(_x(_o(b[3], b[1], b[5], b[7]), b[0], b[2], b[4], b[6]))

def kdf_v3(seed):            # JIN4kff0i, algo_ver 3.0, seed >= 192 bytes (first 192 used)
    assert len(seed) >= 192
    e = bytearray(seed[:192]) + bytes(64)
    for n in range(192, 256):
        e[n] = seed[(((((n - 190) * (n - 188) * (n - 184)) & 0xffffffff) >> 6) & 0xffff) % 192]
    b = _blocks(e)
    return bytes(255 - v for v in _x(b[1], b[3], b[5], _o(b[2], b[0], b[4], b[6]), b[7]))

def IDX_V2(x):
    return (x * x) % 214

KDF = {'2': kdf_v2, '2.1': kdf_v21, '3.0': kdf_v3}
