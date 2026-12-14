#!/usr/bin/env python3
"""Reference implementation of GeoComplySDK packet protection (iOS build analysed in re/geo/protocol.md).

Confidence tags follow re/geo/BRIEF.md: [S] static, [E] emulated, [G] guess.

  * KDFs (algo_ver 2 / 2.1 / 3.0) .......... [E] verified bit-exact against the original methods
  * V1 geo packet (static AES-256-CBC) ..... [S] (CCCrypt args, key/IV recovered from arr/idx tables)
  * V2 geo packet (RSA + KDF + AES-CBC) .... [S] structure; RSA padding OAEP-SHA1 [S for RiskSentry, G for geo]
  * RiskSentry wrapper (RSA + KDF + AES-GCM)  [S] field names / algorithms from code + log strings
  * Bootstrap-license container ............ [G] layout inferred from the decryptor's error strings

Requires: cryptography (pip install cryptography).
"""
import base64, hashlib, hmac, json, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kdf import KDF, kdf_v2, kdf_v21, kdf_v3  # noqa: E402
from cryptography.hazmat.primitives import padding, hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding as apad  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

# ---------------------------------------------------------------- static keys (V1)
# -[pcJR1sfDZ(GCGeoPacketProcessor) JS8YRLDspJNX] builds them from {arr,idx} pieces; the key string is
# copied with getCString:maxLength:33 into a zeroed 33-byte buffer -> 31 chars + NUL = 32-byte AES-256 key.
V1_KEY_STR = '4rf5KyEjw8cjdisnGieJIUhjjhj5f6z'
V1_IV_STR = 'gd74jRE90vVD351R'
# -[WbJlP_oLGXn1(GCLatencyCollector) init]: latency-data encryption (same scheme)
LATENCY_KEY_STR = '6uf4xyEyw8cyvkenGkeHkxhabhy2f6z'
LATENCY_IV_STR = 'gn79yuE90vDV761u'
# -[YpYSsgsIfAd OcubaEGnt]: HMAC-SHA256 key for hashing collected strings (learned words, ...)
WORDS_HMAC_KEY = b'1023456789bedcfa'


def _key32(s):
    return s.encode()[:32].ljust(32, b'\0')


def _iv16(s):
    return s.encode()[:16].ljust(16, b'\0')


def aes_cbc_encrypt(key, iv, data):
    p = padding.PKCS7(128).padder(); data = p.update(data) + p.finalize()
    e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return e.update(data) + e.finalize()


def aes_cbc_decrypt(key, iv, data):
    d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    out = d.update(data) + d.finalize()
    u = padding.PKCS7(128).unpadder()
    return u.update(out) + u.finalize()


def b64_crlf(data):
    """sub_425C(data, len, 1, &out): base64, CRLF after every 64 output chars."""
    s = base64.b64encode(data).decode()
    return '\r\n'.join(s[i:i + 64] for i in range(0, len(s), 64))


def hmac_hex(key, msg):
    """-[gCHo20Xj eA7g9p2a]: HMAC-SHA256(key=UTF8 key string, msg=UTF8 packet XML) as lowercase hex."""
    return hmac.new(key.encode(), msg.encode(), hashlib.sha256).hexdigest()


def pubkey_md5(pem):
    """-[a3IVB64zAQH X57VqSqsUgzg]: MD5 over the UTF-8 PEM *string*, colon-separated hex."""
    return ':'.join('%02x' % b for b in hashlib.md5(pem.encode()).digest())


# ---------------------------------------------------------------- geo packet V1
def v1_encrypt_packet(xml, retransmissions=0):
    """-[gCHo20Xj KJtSpOsid2q] + -[ZOt01iQCpTT7 w4yEtibP]. Returns HTTP body (str)."""
    xml = xml.replace('PACKET_RETRY_TEMPLATE', str(retransmissions))
    ct = aes_cbc_encrypt(_key32(V1_KEY_STR), _iv16(V1_IV_STR), xml.encode())
    return b64_crlf(ct)


def v1_decrypt(body):
    """V1 responses (and V2 fallback): -[ZOt01iQCpTT7 qfWN8LVzrRGa] -> AES-256-CBC with the static key."""
    raw = base64.b64decode(''.join(body.split()))
    return aes_cbc_decrypt(_key32(V1_KEY_STR), _iv16(V1_IV_STR), raw).decode()


# ---------------------------------------------------------------- RSA
def rsa_oaep_sha1(pem, data):
    pub = serialization.load_pem_public_key(pem.encode() if isinstance(pem, str) else pem)
    return pub.encrypt(data, apad.OAEP(mgf=apad.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None))


# ---------------------------------------------------------------- geo packet V2
def v2_encrypt_packet(xml, server_pub_pem, algo_ver='2', retransmissions=0, seed=None, iv=None):
    """-[gCHo20Xj khvZe22RdN]. algo_ver '2' (CAARzexzHmLX) or '2.1' (SmXatAfJ, when config flag ih8jEEac).
    Returns (json_body_bytes, aes_key) - keep aes_key to decrypt the response."""
    seed = seed or os.urandom(214)                       # bdJs3Ox3i H0LXPJNBa8p:214 (SecRandomCopyBytes)
    key = KDF[algo_ver](seed)                            # oTA0onYJ -> 32 bytes
    iv = iv or os.urandom(16)
    xml = xml.replace('PACKET_RETRY_TEMPLATE', str(retransmissions))
    enc_req = base64.b64encode(aes_cbc_encrypt(key, iv, xml.encode())).decode()   # -[ZOt01iQCpTT7 VdpHMuKS]
    body = {
        'enc_rs': base64.b64encode(rsa_oaep_sha1(server_pub_pem, seed)).decode(),  # jvgwQf4WZgyT zTRaRs9SXh
        'enc_req': enc_req,
        'enc_iv': iv.hex(),                                                         # GAPjmGC1pW (hex, 32 chars)
        'algo_ver': float(algo_ver) if algo_ver == '2.1' else int(algo_ver),        # NSNumber 2 / 2.1
        'pubkey_md5': pubkey_md5(server_pub_pem),
    }
    return json.dumps(body, separators=(',', ':')).encode(), key


def v2_decrypt_response(body, aes_key):
    """-[pcJR1sfDZ r2JVZLVccGRy]: {"enc_res": b64, "enc_iv": hex} -> AES-256-CBC(aes_key) -> response XML."""
    j = json.loads(body)
    return aes_cbc_decrypt(aes_key, bytes.fromhex(j['enc_iv']), base64.b64decode(j['enc_res'])).decode()


# ---------------------------------------------------------------- RiskSentry
def rs_encrypt(protobuf, server_pub_pem, algo_ver='3.0', seed=None, nonce=None):
    """GCRiskSentryRequestEncryptor encryptDataSubmissionWithProtobuf:publicKeyPEM:error: (sub_1B5A00 case).
    algo_ver used by RS is not recoverable statically ([G] 3.0 = JIN4kff0i, the only KDF not used by geo V2)."""
    seed = seed or os.urandom(214)
    key = KDF[algo_ver](seed)
    nonce = nonce or os.urandom(12)
    ct_tag = AESGCM(key).encrypt(nonce, protobuf, None)
    body = {'enc_req': base64.b64encode(ct_tag[:-16]).decode(),
            'enc_rs': base64.b64encode(rsa_oaep_sha1(server_pub_pem, seed)).decode(),
            'nonce': base64.b64encode(nonce).decode(),
            'tag': base64.b64encode(ct_tag[-16:]).decode(),
            'algo_ver': algo_ver,
            'pubkey_md5': pubkey_md5(server_pub_pem)}
    return json.dumps(body).encode(), key


def rs_decrypt_response(body, aes_key):
    """GCRiskSentryResponseDecryptor: {"enc_res","nonce","tag"} (base64) -> AES-256-GCM -> protobuf/JSON."""
    j = json.loads(body)
    return AESGCM(aes_key).decrypt(base64.b64decode(j['nonce']),
                                   base64.b64decode(j['enc_res']) + base64.b64decode(j['tag']), None)


def parse_bootstrap_license(blob):
    """[G] GCBootstrapLicense container (decryptor sub_58D5B0; lengths are big-endian u32, cf. -[S3Yq9Q0omE
    sGDYvtUM6b] = bswap32). Order follows the decryptor's error strings: version, seed, nonce, ciphertext, tag."""
    p = 0
    def u32():
        nonlocal p; v = struct.unpack_from('>I', blob, p)[0]; p += 4; return v
    n = u32(); ver = blob[p:p + n].decode(); p += n
    n = u32(); seed = base64.b64decode(blob[p:p + n]); p += n
    nonce = blob[p:p + 12]; p += 12
    n = u32(); ct = blob[p:p + n]; p += n
    tag = blob[p:p + 16]; p += 16
    key = {'2': kdf_v2, '2.1': kdf_v21, '3.0': kdf_v3, '3': kdf_v3}[ver](seed)
    return ver, AESGCM(key).decrypt(nonce, ct + tag, None)


if __name__ == '__main__':
    x = '<demo retry="PACKET_RETRY_TEMPLATE"/>'
    b = v1_encrypt_packet(x, 1)
    assert v1_decrypt(b) == x.replace('PACKET_RETRY_TEMPLATE', '1')
    print('V1 body:', b[:60], '...')
    print('hmac  :', hmac_hex('secret', x))
