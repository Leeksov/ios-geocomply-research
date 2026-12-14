# GeoComplySDK: native anti-tamper / RASP core

Target: `samples/geo/GeoComplySDK_deflat2` (headless private DB copy, never saved). VAs are those of
`GeoComplySDK(_deflat/_deflat2)` — deflattening patches in place, so addresses match the original.
Confidence: **[S]** static/decompiled, **[E]** emulated, **[G]** guess. Tools used: headless `idaq.sh`
on `GeoComplySDK_deflat2.i64`, and `mvgdeob` + Unicorn slice/whole-function emulation
(`re/geo/obf_tools/raspemu.py`, plus `rasp/slice2.py` for the svc numbers). The ida-assist MCP was not used.

## 0. TL;DR

The protection is iXGuard's RASP ("runtime application self protection"), in **three bodies plus a mod_init**,
all CFF-flattened, all calling their APIs through a **private dlsym table** (so none of the sensitive imports
appear in the import table) and making **raw `svc #0x80` syscalls** whose numbers are computed as `const − key`
MBA forms. The core never touches Hex-Rays-visible logic: every "detected" edge either (a) lands on one of
**19 `brk #1` fail-closed traps** (a hard crash), or (b) the result is serialised by the SDK into the geo packet's
**`rtp` / `rtp_list*`** fields (iXGuard runtime-protection list) and **`app_attest` / `challenge` / `attestation`**
(Apple App Attest). The SDK's *own* vendor detectors (see `detections.md`) separately feed
`tamper / app_hooked / hooked_id / jailbreak / rooted / process_debugged / debug / lldb_attached / app_encrypted_status`.

What the core actually did in emulation (cold run from each entry, `--ok`): resolved its 34-entry API table,
`fopen("/opt/homebrew/bin/brew")` (Mac detection), two `sysctl` **name2oid** lookups for
`security.mac.amfi.developer_mode_status` and `security.mac.amfi.launch_env_logging` (AMFI dev-mode), and
`syscall(58)` = readlink — then returned. The unlink/unmount/`__mac_syscall` syscalls sit on other branches.

## 1. Function inventory

| body | VA (chunks) | size | CFF | role |
|---|---|---|---|---|
| `+[xLd2HhMPC z1MH5mNw]` | 0x520b94 (7 chunks → 0x55102c) | ~200 KB | stack, 1371 edges | **main ObjC RASP body**: all checks, 34-API dlsym table, 13 raw svc, 16 `brk` |
| `+[xLd2HhMPC UVA2sgG3ptn]` | 0x4ff274–0x500b2c | ~6 KB | stack (jpt_500AEC, 105 cases) | **dispatch-once trigger** injected into getters; spin-locks `dword_8CE598`/`dword_8CF4D8`, runs the core at most once per process, then returns the real property |
| `sub_503080` | 0x503080–0x507c44 | ~19 KB | stack (jpt_5055F0) | **ObjC RASP helper body C**: shares the same 34-API table; `__mac_syscall`; 2 `brk` |
| `sub_740F6C` | 0x740f6c–0x745fa4 | ~20 KB | stack (jpt_742EFC) | **Swift RASP body**: CryptoKit AES-GCM table (`0x8cd290`); `__mac_syscall`; 1 `brk` |
| `InitFunc_0` | 0x739764–0x73a440 | ~3 KB | stack (jpt_739DB4) | **mod_init load-time integrity compare** (Swift side) |
| `sub_74AC10` | 0x74ac10–0x74af28 | ~0.8 KB | linear | CF-based reader of `/System/Library/CoreServices/SystemVersion.plist` (OS/version, iOS-on-Mac) |
| `sub_3766AC` (=`off_8AA888`) | — | — | — | the API-index→call dispatcher that the 219 `BLR` sites go through |

Invocation [S/G]: `z1MH5mNw` and `UVA2sgG3ptn` are class methods of `xLd2HhMPC` whose only static xref is the ObjC
method list (0x773350/0x77335c); they are reached dynamically. The class `xLd2HhMPC` is messaged from `sub_123480`
and `sub_2A56E0` (classref 0x893ae0). `InitFunc_0` runs automatically at image load (mod_init). `UVA2sgG3ptn` is
also inlined into ordinary getters so the checks run repeatedly during execution (see `detections.md` §5).

## 2. API resolution — two private dlsym tables (no imports) [E]

The core resolves everything itself with `dlsym(RTLD_DEFAULT/-2, name)`; the name strings are inline-decrypted into
the table and are **not** in `geo_decrypted_strings.json`. Emulating each entry dumped the full set.

**ObjC table @ `0x8b3550`, 34 names** (shared by `z1MH5mNw` *and* `sub_503080`; also used by the crypto
encryptors `sub_A3F54`/`sub_8C3F4` via `off_8B52A0`):

```
mach_port_destroy  mach_port_allocate  mach_port_insert_right  mach_port_extract_right
task_get_special_port  mach_msg                       ← Mach exception-port / debugger check
_dyld_image_count  _dyld_get_image_header             ← injected-dylib enumeration
method_setImplementation  class_getInstanceMethod     ← swizzle / hook detection
unmount  syscall  getenv  __error                     ← raw env / fs / errno
CCCrypt  SecKeyGetBlockSize  SecKeyCreateEncryptedData  SecKeyCreateDecryptedData
SecKeyIsAlgorithmSupported  SecKeyCopyPublicKey        ← report encryption + App Attest key ops
objc_msgSend  objc_msgSendSuper2  objc_alloc  objc_alloc_init  objc_allocWithZone(…)  objc_opt_class
objc_opt_isKindOfClass  objc_getProperty  sel_registerName  dispatch_once  malloc  free  CFRelease  fclose  lround
```

**Swift table @ `0x8cd290`, 37 names** (`sub_740F6C`): CryptoKit AES-GCM + Foundation bridging + Swift runtime:

```
CryptoKit.AES.GCM.seal(_:using:nonce:)      CryptoKit.AES.GCM.open(_:using:)
CryptoKit.AES.GCM.SealedBox(nonce:ciphertext:tag:)  .SealedBox.ciphertext/.tag/.nonce
CryptoKit.AES.GCM.Nonce(data:) / Nonce()    CryptoKit.SymmetricKey(data:)   CryptoKit.CryptoKitError
Foundation.Data <-> NSData/NSString/NSDictionary bridging, ContiguousBytes/DataProtocol
swift_willThrow  swift_dynamicCast  swift_getErrorValue  swift_errorRetain/Release  swift_bridgeObjectRelease
swift_initStackObject  swift_arrayDestroy  swift_setDeallocating
method_setImplementation  class_getInstanceMethod  objc_msgSend  objc_msgSendSuper2  objc_allocWithZone
sel_registerName  dispatch_once  lround
```

So the ObjC body seals its report with **CCCrypt + SecKey (RSA/EC)**, the Swift body with **CryptoKit AES-GCM**;
both carry `method_setImplementation`/`class_getInstanceMethod` for swizzle work.

Secondary resolver `sub_74AC10` dlsym's CoreFoundation plist APIs (`CFDataCreateWithBytesNoCopy`,
`CFPropertyListCreateWithData`, `CFStringCreateWithCStringNoCopy`, `CFDictionaryGetValue`, `CFGetTypeID`,
`CFStringGetTypeID`, `CFStringGetCString`, `CFRelease`) and `fopen("/System/Library/CoreServices/SystemVersion.plist","r")`
→ reads the OS build/version (and detects iOS-on-Mac). [S/E]

The 219 `BLR` calls inside `z1MH5mNw` all dispatch through `off_8AA888` (=`sub_3766AC`, 124×) and `off_8C1668` (90×),
i.e. an **index→resolve→call** thunk; the API identity at each site is a runtime index, so per-site binding is not
static. The resolved-API set above (from emulation) is what the thunk calls.

## 3. The checks (instruction-level evidence)

Grounding: API set [E], svc numbers/args [E/S], strings [E]. The assignment of an API/syscall to a *named* check is
[S/G] — consistent with the resolved APIs, the raw syscalls, and the SDK's own detectors (`detections.md`).

| check | mechanism | evidence |
|---|---|---|
| **Mac detection** | `fopen("/opt/homebrew/bin/brew")` → if the Homebrew binary opens, the "iOS" app is really on an Apple-Silicon Mac. Backed by `sub_74AC10` reading `SystemVersion.plist`. | [E] fopen path printed; `aOptHomebrewBin` |
| **AMFI developer mode** | `sysctl({0,3}, 2, &oid, &len, "security.mac.amfi.developer_mode_status", 39)` and `…"security.mac.amfi.launch_env_logging"` — the `{0,3}` mib is **name2oid**; the OIDs are then read to test whether AMFI dev-mode / launch-env logging is enabled (dev-fused / jailbroken device). | [E] both strings captured at svc 0x55010c / 0x550290 |
| **Sandbox / MAC policy** | `__mac_syscall(policyname, 2, arg)` ×3 (0x52f3e4, 0x54832c, 0x505384) — policy name is runtime-decrypted into `qword_8C4B80` / `qword_8B5740` (statically encrypted). Queries a MAC policy ("Sandbox"/"AMFI") → sandbox-escape / AMFI state. | [S] svc+args [E]; policy name [G] |
| **Jailbreak write/unmount test** | 8× `unlink(path)` (paths built in the `X19` frame) + 1× `unmount(path,flags)` (path @`xmmword_8C09F8`). A sandboxed app must fail these; success ⇒ jailbroken. `CSET …,CS` captures the error flag after each. | [E] svc=10/159; [S] arg setup |
| **readlink probe** | `syscall(58, …)` via the dlsym'd `syscall` (symlink/path resolution — e.g. resolving `/var` → rootless-JB layout). | [E] `DYN syscall 0x3a` |
| **Mach exception-port / debugger** | `task_get_special_port` + `mach_port_allocate/insert_right/extract_right/destroy` + `mach_msg` — the classic "who owns the task exception port" debugger probe. | [E] all 6 resolved |
| **Injected dylibs** | `_dyld_image_count` + `_dyld_get_image_header` walk the loaded-image list (combined with `getenv` for `DYLD_*`). | [E] |
| **Swizzle / IMP hooking** | `class_getInstanceMethod` + `method_setImplementation` — read/compare (and re-set) IMPs to detect or defeat hooks. | [E] |
| **Code signature / cryptid** | the SDK's `-[ZX8dhZcUg3 ZA4pMM3Kapr]` / `sub_2D0368` / `sub_11B058` parse `LC_ENCRYPTION_INFO` and `_CodeSignature` → `app_encrypted_status`; the native core's report is also encrypted with SecKey/CCCrypt. | [S] (`detections.md` DBG-6/7, HK-9) |
| **Secure Enclave probe** | `-[KJ4HERlo vaapBRa4Za5_]` 0x1a1dec generates/signs/verifies an SE key `com.gc.se.check.v1.…`; a failed verify ⇒ `tamper`. | [S] (`detections.md` HK-8) |
| **Frida / debugserver ports** | `-[QrOrh7Npq DNgblkrtXnnc]` TCP-connects to `127.0.0.1` over a config port range (27042 etc.). | [S] (`detections.md` HK-5) |
| **App Attest** | GCAppAttest{Challenge,Verification,Assertion,Attestation}Info + SecKey*; the core "references `GCAppAttestChallengeInfo`". | [S] classes; [E] SecKey* |

## 4. Raw `svc #0x80` syscalls (15 in the RASP core) [E/S]

Each number is `X16 = const − key_global`, where `key_global` = `qword_8C56E0`=0x8d924019b2ff59ce (z1),
`qword_8BD420`=0x6484cc9bc498ad79 (503080), `qword_8CCB80`=0xd0294ff59157bc55 (Swift). All the MBA encodings
(`(−k|C)+(−k&C)`, `(−k^C)+2(−k&C)`, `2(−k|C)−(−k^C)`, `C−(~(−k))−1`) reduce to `C − k`. Values below were confirmed by
slice-emulating each site (`rasp/slice2.py`) and by the whole-function run.

| pc | num | syscall | args | meaning |
|---|---|---|---|---|
| 0x524918 0x527e7c 0x52b17c 0x5311a4 0x53d8d0 0x540f58 0x54687c 0x550e68 | 10 | `unlink(path)` ×8 | X0 = `X19+off` (runtime path) | fs write/delete test (sandbox-escape probe) |
| 0x524f44 | 159 | `unmount(path,flags)` | X0 = `xmmword_8C09F8` | unmount test (JB) |
| 0x52f3e4 | 381 | `__mac_syscall(pol,2,arg)` | X0=`qword_8C4B80` X1=2 X2=`X19+0x110` | MAC/sandbox policy query |
| 0x54832c | 381 | `__mac_syscall(pol,2,arg)` | X0=`qword_8C4B80` X1=2 X2=`X19+0x10` | MAC/sandbox policy query |
| 0x55010c | 202 | `sysctl({0,3},2,oid,len,name,39)` | name=`security.mac.amfi.developer_mode_status` | AMFI name2oid → dev-mode |
| 0x550290 | 202 | `sysctl({0,3},2,oid,len,name,39)` | name=`security.mac.amfi.launch_env_logging` | AMFI name2oid → launch-env logging |
| 0x505384 (`sub_503080`) | 381 | `__mac_syscall(pol,2,arg)` | X0=`qword_8B5740` X1=2 | MAC/sandbox policy query |
| 0x745634 (`sub_740F6C`) | 381 | `__mac_syscall(pol,2,arg)` | X0=`qword_8CCB28` X1=2 X2=`X19+0x60` | MAC/sandbox policy query (Swift) |

So: **8× unlink, 1× unmount, 3× `__mac_syscall` (ObjC: 2 in z1 + 1 in body C), 2× sysctl name2oid (AMFI), 1× Swift
`__mac_syscall`** = 15 raw svc. (This corrects `obfuscation.md` §6, which listed "2× sysctl + 8 dynamic"; both
sysctls are AMFI name2oid, and the 8 "dynamic" are the `unlink`s.) In addition the dlsym'd `syscall` makes
`syscall(58)` = readlink, and `fopen` is used for `/opt/homebrew/bin/brew` and `SystemVersion.plist`.

## 5. The `brk #1` traps (19) [S]

| body | count | PCs |
|---|---|---|
| `z1MH5mNw` | 16 | 0x522bb4 0x5273f8 0x52ab5c 0x52e508 0x52fb50 0x531e44 0x534ccc 0x53bb24 0x53d588 0x547a6c 0x548ccc 0x548ce8 0x549f88 0x54e514 0x54f2a8 0x54f5c8 |
| `sub_503080` | 2 | 0x503fd0 0x50759c |
| `sub_740F6C` | 1 | 0x7447c4 |

Every trap is the **same iXGuard fail-closed crash idiom**, reached only through a CFF jumptable case:

```
… ; STR W#reason,[X19,#0x348]      ; set a per-run reason code (0xF8,0x313,0x29E,0x53F,0x41C,0x230,0x15B,…)
   ; (often) LDR X8,[off_8B52A0+(off_8B5328-…)]  ; = loc_549748, the z1 self-IMP re-dispatch slot
   B  <normal path>                 ; the opaque-predicate "good" edge always taken
AND/ORR X8,X29,#8 ; EOR X9,X29,#8 ; LSL/SUB ; STR #tag,[X8,X9] ; STR #tag,[X29,var_s0]
BRK #1                              ; dead fall-through
```

They are not per-detection crashes; they are anti-patching landmines. In a clean run the opaque/`B.EQ` edge is always
taken and no `brk` fires (confirmed: both `--ok` and default emulations returned cleanly). If an analyst flips a guard
branch, control drops into the adjacent `brk #1` and the process dies. The small tag written just before (`0x28 '('`,
`0x24 '$'`, `0x20 ' '`, `0x1C`, `0x18`, `0x14`, `4`, `8`) is the iXGuard trap-reason marker on the stack. `0x348` is a
per-instance "current state / reason_code" field, re-used across the dispatcher.

## 6. How results are reported — RTP list / App Attest vs crash

Two outcomes, no third:

1. **Crash** — the `brk #1` traps above (hard fail), used when a guard is tampered with. The core does **not** crash
   merely because it is on a jailbroken device; detection results flow to the packet (below).
2. **Geo packet** — built by `-[gCHo20Xj gG5t7Q3sy]` 0x5fffcc. Field emit PCs (from `builder_refs.json`):

   | packet field | emit PC | source (what feeds it) |
   |---|---|---|
   | `rtp_list_data` | 0x604430 | RTP list object via obfuscated getter on collector ivar `[X26+0x1200]`; boolValue/`%@` |
   | `rtp_list_hv` | 0x604464 | RTP list hash/version |
   | `rtp_list_ts` | 0x6044b8 | RTP list timestamp |
   | `rtp_list` | 0x604514 | the RTP (runtime-tamper-protection) detection list |
   | `rtp` | 0x60e4e4 | RTP summary (performSelector on collector) |
   | `app_attest` | 0x624590 | GCAppAttest* (performSelector) |
   | `challenge` | 0x604df0 (×3) | `GCAppAttestChallengeInfo.challenge` |
   | `attestation` | 0x63d66c | `GCAppAttestAttestationInfo.attestation` |

   The `rtp*` cluster is the **iXGuard RASP output** — corroborated by the binary's own strings `aRtpList`,
   `aRtpListData/Hv/Ts`, `aRtp`, config keys `aGcRtpDetectedP` (`gc_rtp_detected_paths`, the rootless-JB path hits,
   `detections.md` JB-6) and `aIos217RtpDetec` (`ios_217_rtp_detected…`). `app_attest`/`challenge`/`attestation`
   are the Apple **App Attest** channel (the four `GCAppAttest*Info` classes + the core's SecKey* usage).

3. **SDK vendor detectors** (not the iXGuard core — see `detections.md`) feed the remaining integrity fields:
   `tamper` 0x61f478 (SE probe `KJ4HERlo`, read next to `sigErr`), `app_hooked`/`hooked_id` 0x6211c0/0x61c8b4
   (dyld/IMP image map `D8vpKXa3`, read next to `tweak`), `process_debugged`/`lldb_attached`/`debug`
   0x604840/0x604738/0x6046a4 (`SQX9IBYpya` P_TRACED/TIOCGWINSZ/isatty), `app_encrypted_status` 0x604988 (cryptid),
   `jailbreak`/`rooted` 0x605244/0x618704 (the `k5gV41tvv2D` engine).

Note: `qword_8C56E0` and `qword_8C4B80` are **internal** to `z1MH5mNw` (the svc-number key / the `__mac_syscall`
policy buffer), not output channels — this corrects the earlier `detections.md` HK-10 guess that the core publishes
state through `qword_8C56E0`.

## 7. RASP-check → packet-field map (the deliverable)

| RASP check (native core) | feeds packet field(s) | conf |
|---|---|---|
| iXGuard RASP aggregate (hooks, swizzle, dyld, env, sandbox/AMFI, Mac, unlink/unmount probes) | `rtp_list`, `rtp_list_data`, `rtp_list_hv`, `rtp_list_ts`, `rtp` | S/G |
| App Attest (GCAppAttest*Info + SecKey*) | `app_attest`, `challenge`, `attestation` | S |
| Secure Enclave probe (`KJ4HERlo vaapBRa4Za5_`) | `tamper` | S |
| dyld/IMP hook map (`D8vpKXa3`), RE-ports/libs (`QrOrh7Npq`) | `app_hooked`, `hooked_id` | S |
| cryptid / code-signature (`ZX8dhZcUg3`, `sub_11B058`, `sub_2D0368`) | `app_encrypted_status` | S |
| debugger (`SQX9IBYpya`: P_TRACED, TIOCGWINSZ, isatty) | `process_debugged`, `lldb_attached`, `debug` | S |
| jailbreak engine (`k5gV41tvv2D`); rootless `/private/preboot` paths | `jailbreak`, `rooted`, `rtp_list` (`gc_rtp_detected_paths`) | S |
| guard tampered (any body) | **crash** (`brk #1`) | S |

## 8. Method / confidence notes

- svc numbers [E]: resolved by setting the three key globals and slice-emulating each site to the svc, reading
  X16/X0–X4 (`rasp/slice2.py`); cross-checked by hand (`C − key`) and by the whole-function run. 8×unlink confirmed
  by both; the AMFI name2oid strings and `syscall(58)` came out of the live run.
- API tables [E]: dumped from `raspemu.py` dlsym logging (ObjC @0x8b3550 ×34, Swift @0x8cd290 ×37).
- brk/svc/blr locations [S]: `out/geo_iter/GeoComplySDK.mvgmap.json` filtered to the function ranges, confirmed by disasm.
- Policy names for `__mac_syscall` are decrypted in place at runtime ([G] "Sandbox"/"AMFI"); the static buffers are
  encrypted. Per-`BLR` API identity is a runtime index through `sub_3766AC`, so individual call-site→API bindings are
  not statically resolved.
- `InitFunc_0` is a load-time integrity compare: it indexes the mach-header/struct argument (MBA-keyed indices from
  `qword_8CD8F0`, stride 0x298 then 8), dereferences `+0x26169190`, and compares with `0xFA6B660924041686 − key`
  → `W20` pass/fail, then dispatches [S/G].

## 9. Files
- `re/geo/rasp.md` (this file).
- `re/geo/rasp_apply.py` — IDAPython comments/renames for the svc sites, brk traps, dlsym tables and entrypoints
  (not run on the real DB).
- scratch tooling: `…/scratchpad/rasp/slice2.py` (svc resolver), reused `re/geo/obf_tools/raspemu.py`.
