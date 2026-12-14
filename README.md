# ios-geocomply-research

Independent static reverse-engineering of **GeoComplySDK** (iOS, arm64) — the "RiskSentry" /
GeoGuard geolocation-compliance & anti-spoofing SDK, obfuscated with Guardsquare **iXGuard**
(the same obfuscator family as Riot's Mobile Vanguard). Analysis is of a single shipped build
from the *GeoGuard Location Validator* app; all addresses are build-specific.

Start with **[OVERVIEW.md](OVERVIEW.md)** — the consolidated writeup with diagrams.

## What this covers
- **Obfuscation & deobfuscation** — iXGuard CFF (selective, stack-state jump tables), `K−key`
  immediates, ObjC class/selector renaming, runtime string/selector encryption, native RASP; and
  how it was removed (an offline emulation-based deobfuscator + a patch for the residual cases).
- **Architecture** — `GeoComplyClient` → internal + MyIP + beacon + latency; the geolocation
  operation DAG; `GCVarsPool`.
- **How a location is verified** — the two-layer model: the client collects a large, cross-checking
  evidence packet (GPS + mock/sim flags, WiFi/beacon/cell, IP/DNS, VPN/proxy, NTP/latency, device
  integrity, App Attest) and the **GeoEngine server** renders the verdict. The on-device anti-spoof
  only ensures the evidence is genuine.
- **Evidence packet** — the reconstructed V1 XML tree (563 tags, 128 sections) and V2 JSON, with a
  field → detector/collector cross-link.
- **Detections** — catalog of 101 checks (jailbreak, debugger, hooking, VPN, proxy, mock-location,
  emulator, Secure-Enclave, Mac-detection, …).
- **RiskSentry** — the ~28 feature collectors, bootstrap/config, ancillary services, logging.
- **Crypto & protocol** — V1/V2 seal, the KDFs, key chain, pinning, reconstructed protobuf schema,
  and the full geolocation error-code table.

## Layout
- `OVERVIEW.md` — master document.
- `docs/` — per-area reports (architecture, obfuscation, protocol, detections, risksentry,
  pipeline, response, rasp, packet_structure, builder_fields).
- `data/` — `proto/risksentry.proto`, `keys/` (keys embedded in the binary; see
  `data/keys/README.md`), `detections.csv`, decrypted-string dumps, the packet builder's reference
  dump.
- `tools/` — the analysis scripts (string/selector decryptors, ObjC-metadata parser, the packet
  builder carver, the deobfuscator patch, IDA apply scripts).

## Keys
`data/keys/` contains the symmetric keys and IVs **hard-coded in the binary** (V1 packet key/IV,
latency key/IV, HMAC key) plus the config/bootstrap key notes. These are statically extractable
from the shipped binary by anyone; no live session key, no device credentials, and no server-side
material are present. See `data/keys/README.md`.

## Disclaimer
Independent interoperability/security research of an anti-fraud SDK, for study only. No tooling for
bypassing the SDK or spoofing a location is provided. Addresses and keys are specific to the one
analysed build.
