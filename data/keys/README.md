# GeoComplySDK — embedded key material

Recovered statically from `samples/geo/GeoComplySDK` (see `../protocol.md` §Keys). Machine-readable copy:
`static_keys.json`. Reference implementation: `../protocol_tools/geo_crypto.py`.

| Name | Value | Algorithm / use | Where built | Conf. |
|---|---|---|---|---|
| geo V1 key | `4rf5KyEjw8cjdisnGieJIUhjjhj5f6z` + `\0` (32 B) | AES-256-CBC/PKCS7 of the V1 geo packet XML, V1 responses, V2 fallback | `-[GCGeoPacketProcessor JS8YRLDspJNX]` 0x321a74 (also `-[ZZAXERknlw7N IzALC79tKfP]`) | [S] |
| geo V1 IV | `gd74jRE90vVD351R` | same | same | [S] |
| latency key | `6uf4xyEyw8cyvkenGkeHkxhabhy2f6z` + `\0` | AES-256-CBC of latency-data uploads | `-[GCLatencyCollector init]` 0x31b16c | [S]/[G] use |
| latency IV | `gn79yuE90vDV761u` | same | same | [S] |
| words HMAC key | `1023456789bedcfa` | HMAC-SHA256 (hex) over collected word lists | `-[YpYSsgsIfAd OcubaEGnt]` 0x31682c | [S] |

How the V1 key is hidden: the key is never a literal. `JS8YRLDspJNX` builds an NSArray of
`@{@"arr": <constant NSArray of 1-char NSStrings>, @"idx": <NSNumber>}` (three shuffled alphabets
`0-9`, `a-z`, `A-Z` at `off_837B98`, `off_837AA8`, `off_837580`) and stores it in
`processor.zxNM3UE9` (key) / `processor.N6cOJQlp` (IV); `KJtSpOsid2q` concatenates `arr[idx]`,
archives the key string with `NSKeyedArchiver`, and `-[GCCrypto w4yEtibP]` unarchives it and copies
it with `getCString:maxLength:33` into a zero-filled 33-byte buffer (so 31 chars -> 32-byte key with a
trailing NUL). `arr_idx_keys.py` reproduces this.

Not embedded (server/license-provided, so nothing to extract):

* **Server RSA public key** (`enc_rs` for geo V2 and RiskSentry): `varsPool.dL2z4Czf`, parsed from the
  license/config XML element `server_pub_key` (`-[ojZkZmEQfTqC parser:didEndElement:…]` 0x32fcd0).
  RiskSentry uses `publicKeyPEM` from the bootstrap license (`trcmiIPazSw` `public-key`).
* **TLS pinning anchors**: `rootCerts` of the bootstrap license (`-[GCBootstrapLicenseManager cachedLicense]`
  -> `vSNqwqpFGC`), installed with `SecTrustSetAnchorCertificates`. No DER/PEM certificate is
  embedded in the binary (searched `30 82 ..` / `MII…` / `-----BEGIN`).
* **HMAC key of the geo packet** (`&h=` URL parameter): `packet.yJ5pbO2yURy` (license-bound secret, [G]).
* **Boundary API HMAC key**: config `boundary_api_secret_key` (`B7ky_3p3 XIjzJ8UH`).
* **Per-request AES keys** (V2 / RiskSentry): derived from 214 random bytes (`SecRandomCopyBytes`) with
  the custom KDFs in `../protocol_tools/kdf.py`; the seed travels RSA-OAEP-encrypted as `enc_rs`.
