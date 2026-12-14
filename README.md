# ios-geocomply-research

Independent static reverse-engineering of **GeoComplySDK** (iOS, arm64) — the "RiskSentry" /
GeoGuard geolocation-compliance & anti-spoofing SDK, obfuscated with Guardsquare **iXGuard**
(the same obfuscator family as Riot's Mobile Vanguard). Analysis is of a single shipped build
from the *GeoGuard Location Validator* app; all addresses are build-specific.

Start with **[OVERVIEW.md](OVERVIEW.md)** — the consolidated writeup with more diagrams.

## Architecture at a glance

```mermaid
graph LR
  Host[Host app] -->|GeoComplyClient API| Facade["GeoComplyClient → GCClientProxy (gwDMgNszWQfE)"]
  Facade --> Client["GeoComplyClientInternal (i5TgNxcJ1c6w)"]
  Facade --> MyIP["GCMyIPService (t_uZEvS6x)"]
  Facade --> Beacon["GCNearbyBeaconScanner (GrYXg18rTNq)"]
  Facade --> Latency["GCLatencyBasedDetector (mjLgs4juSWO)"]
  Client --> OpMgr["GCOperationManager (gA9A9p7ojY)"]
  Client --> Vars["GCVarsPool (gC9IBVHtXfn1)"]
  Client --> RS["GCRiskSentryManager (uj4MXtp7)"]
  OpMgr --> Ops["~20 NSOperations: License/Config/Collect/RASP"]
  Ops --> LocMgr["GCLocationManager (mKT4aqHKmk)"]
  Ops --> NetCol["STUN/SNTP/DNS/ping/traceroute/IP/Wi-Fi/certs"]
  Ops --> RASP["RASP: jailbreak/RE/debugger/hooks/dylibs"]
  Ops --> Submit["GCPackageSubmissionOperation (dcEs18oyiwkR)"]
  Submit --> Builder["GCGeoPacketBuilder (gCHo20Xj, XML)"]
  Submit --> Proc["GCGeoPacketProcessor (pcJR1sfDZ) + protector"]
  Proc --> Cloud["GCCloudService → GCHttpTask → URLSession"]
  Cloud --> Engine[(GeoEngine<br/>URL from license/config)]
  RS --> RSInit["Initializer → BootstrapLicenseManager → CDN loader"]
  RS --> RSCol["DataCollector + scheduler + ~28 feature builders"]
  RS --> RSSub["DataSubmitter"]
  RSInit --> CDN[(cdn.risksentry.prod.geocomply.com)]
  RSSub --> RSSrv[(RiskSentry endpoint from config)]
  Client --> Log["GCLogger / log uploaders"] --> Logger[(logger.geocomply.net)]
```

## How a location is verified

Two layers: the client gathers a large, cross-checking evidence packet; the **GeoEngine server**
renders the verdict. On-device anti-spoof only guarantees the evidence is genuine.

```mermaid
flowchart TD
  A["Host: setLicense: → requestGeolocation:timeout:"] --> B["executeRequestGeolocation:<br/>snapshot userId/reason/phone/session → GCVarsPool"]
  B --> C["GCOperationManager enqueue DAG"]
  C --> D["License → Config (399 ios_* keys) → collectors"]
  D --> E1["GCLocationManager: CoreLocation fix<br/>drop isSimulatedBySoftware / isProducedByAccessory"]
  D --> E2["Anti-spoof ops: JB / RE / Debugger / DeviceSignals / RunningProcess"]
  D --> E3["Network ops: DNS/DNSVal/CellIP/EthIP/SNTP/NetworkService + Wi-Fi, latency, barometer"]
  D --> E4["Native iXGuard RASP core → rtp_list / app_attest"]
  E1 & E2 & E3 & E4 --> F["GCPackageSubmissionOperation.buildSubmitPacket (XML, 128 sections)"]
  F --> G["GCGeoPacketProcessor → postPacketV2 (JSON) | V1 (XML)"]
  G --> H["GCCloudService → GCHttpTask<br/>V2 seal {enc_rs,enc_req,enc_iv,algo_ver,pubkey_md5}; license-CA pinning; Bearer/&h= hmac"]
  H --> I[(GeoEngine)]
  I --> J["response {enc_res, enc_iv} → AES-CBC(per-request key) → XML"]
  J --> K["GeoLocationRequestOperation: ts/drift check (→600)<br/>+ serverErrorCode → client-code map"]
  K -->|code 0| L["didGeolocationAvailable: (+ step-up / re-geolocate)"]
  K -->|mapped error| M["didGeolocationFailed: (SERVER_ERROR)"]
  RS["RiskSentry IsSuspicious verdict"] -. auto re-geolocate .-> B
```

### Anti-spoof cross-checks fed to the server

```mermaid
flowchart LR
  subgraph L["Location provenance"]
    GPS["CLLocation fix"] --> SIM["isSimulatedBySoftware / isProducedByAccessory"]
    GPS --> JUMP["jump vs last-known & last-simulated (dist/speed)"]
    GPS --> SPEED["speed sanity → minus_speed/minus_max_speed"]
    BARO["CMAltimeter pressure+altitude"] --> ALT["altitude consistency"]
  end
  subgraph N["Network truth vs claimed location"]
    VPN["__SCOPED__ utun/ipsec/ppp"] --> VERD
    PROXY["CFProxy + PAC FindProxyForURL"] --> VERD
    IPS["cell_ip vs pub_ip vs my_ip"] --> VERD
    LAT["ping/STUN/WebSocket RTT"] --> VERD
    DNS["DNS answers vs well-known"] --> VERD
    WIFI["connected SSID/BSSID"] --> VERD
    NTP["SNTP offset (clock tamper)"] --> VERD
  end
  subgraph E["Environment integrity"]
    JBK["jailbreak engine"] --> VERD
    HOOK["CLLocationManager IMP owner / dyld map"] --> VERD
    DBG["P_TRACED / cryptid / debugger"] --> VERD
    RASP["native iXGuard RASP (sandbox/AMFI/Mac)"] --> VERD
    SE["Secure Enclave probe → tamper"] --> VERD
    ATT["App Attest attestation/assertion"] --> VERD
  end
  SIM --> VERD; JUMP --> VERD; SPEED --> VERD; ALT --> VERD
  VERD[(GeoEngine cross-correlation → verdict)]
  RSV["RiskSentry: LocationIntegrityScan.isSpoofed, interaction, latency"] --> VERD
```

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
