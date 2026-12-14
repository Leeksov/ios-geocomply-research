# GeoComplySDK: detection, anti-spoofing and environment checks

Target: `samples/geo/GeoComplySDK_deflat` (headless private DB copy, never saved). Confidence tags: **[S]** static/decompiled, **[E]** emulated, **[G]** guess.
Files: `detections.csv` (catalog), `detections_apply.py` (IDAPython: function comments, renames only `sub_*`),
`det_tools/` (`catalog.py` source of truth, `selpool.py` + `pools_all.json` selector-pool decryptor, `geo_selpool_decrypted.json` = 6761 decrypted strings).

## 0. Key enabler: the selector names are decrypted

Almost every `objc_msgSend` in the protected classes uses `sel_registerName(<global>)`. The global is a one-shot
encrypted string pool, decrypted in place by one of six routines: `sub_2EC048`, `sub_4854AC`, `sub_5EA23C` take (buf, size, u32 key),
and `sub_4643AC`, `sub_40A6FC` take (buf, size, keyptr, keylen). `sub_2A3294` is the sixth.
`det_tools/selpool.py` scans the `.asm` for 687 `ADRL X0,buf / MOV W1,size / MOV W2|ADRL X2,key / BL decryptor`
sites and runs each decryptor in Unicorn over the original Mach-O. **[E]** This gives 6761 strings, for example
`0x8A83AE=rangeOfString:`, `0x8B0031=setProxyCode:` and `0x8ADF2A=twR8vJUDSge`. Most decrypted strings are
**obfuscated selector names** of the renamed classes, so call chains can be followed, but the method semantics are still inferred from the code.
Detection *data* such as jailbreak paths, library lists and URL schemes is **not** in these pools. It comes from server config
(`ios_path_list_for_jailbreak_detection`, `ios_get_dlib_info`, `ios_get_bundle_for_ids|paths`, `ios_get_version_for_libs`, …)
or from blobs decrypted by `nu5lPvPr` (`psffQYynL`) at runtime.

## 1. VPN and network interfaces

| check | logic [S] | output |
|---|---|---|
| `-[W5LrgKF0P igmj1O2ZlH5]` 0x7c8ec, `-[JR65AVj_ EC1SEbI9]` 0x2c6468 | `CFNetworkCopySystemProxySettings()["__SCOPED__"]` → for each key (interface name): `rangeOfString:"utun"`/`"ipsec"`/`"ppp"` != NSNotFound | `{vpn_connected: 0/1, protocols: "en0,utun3,…"}` (serialized `co`/`prtcs` by `W5LrgKF0P fBQ8NfvrmZv`) → GeoPacket `vpn_connection`/`is_vpn_connected`; network-info `vpn_settings` |
| `-[P08bN_cnjjh UGBuzFCURgwz]` 0x272d00 / `h6kvfwuQmrPM` 0x2f6a80 | `nw_path_monitor` (+ timer). Gated by `ios_detect_vpn_by_path_monitor` | `nw_vpn` / `system_vpn` [G mapping] |
| `-[DPHAON4h Xxlzw4G6K]` 0x3ce98 | `nw_path_uses_interface_type`: wired→3, wifi→2, cellular→1 (if `nw_path_get_status`≠3); otherwise it enumerates interfaces: `en0`→3, `en*`→2, `pdp_ip*`→1 (none→0). Type *other* (`JnYfG6uS`) = utun/ipsec | RiskSentry `DeviceConnectionType`, CommonFields `isCellular`, `isExpensiveInterface` |
| `-[JR65AVj_ VBXCHu0IypyH]` 0x65e18c | `getifaddrs`, every ifa: status/dst/netmask/address/protocol plus `if_data` counters (ipkts, opkts, ibytes, obytes, mtu, baudr, change, colls, ierrs, oerrs, iqdrs, imcasts, omcasts, noproto) | full interface table (`interface_addresses`/nw_ifs) |
| `-[YduilTFT ZLHywLhMm0sc]` 0x27fec4, `DIu0mJq3wf5` 0x3c10ec | `getifaddrs`, exact name (AF_INET, or AF_INET6 if flag) / name prefix | wifi IP (`en0`), cell IP (`pdp_ip0`) → `cell_ip`, `cell_ips` |
| `-[yqjLdTRfbn JWj6QxjYB]` 0x421fb8 | `anpi0*` AF_INET6 starting `fe80:`; fallback nw list entry `p=="anpi0/ipv6"` | Apple NCM/USB link-local address (tethered-to-Mac indicator) [G use] |
| `-[JR65AVj_ tQqYoxDsSS]` 0x26ec48 | aggregates `SSID_info` (CNCopyCurrentNetworkInfo, `yDeyMLEKW`), `vpn_settings`, `dns_addresses`, `proxy_settings`. Each part has its own config flag | network-info dict |
| `-[pJ06oVQn QgGMCAm5FC]` 0x4040d0 | notification with `config_value` containing `wifi_ne` → NEHotspotNetwork fetch (SSID, BSSID, signal, security type) | RiskSentry `ConnectedWifiData` |

Interface strings checked anywhere in the code: `utun`, `ipsec`, `ppp` (VPN), `en0`/`en` (Wi-Fi/wired), `pdp_ip`/`pdp_ip0` (cellular), `anpi0` (USB NCM).
The binary has no `tap`/`tun` literal.

## 2. Proxy

* `-[JR65AVj_ proxySettings]` 0x19158 / `-[OldYiF0d9CxD N8TrBFhrdVp]` 0x4b0668 read `CFNetworkCopySystemProxySettings` and
  `CFNetworkCopyProxiesForURL(https://www.google.com)`, and take the first proxy dict. **[S]**
* `-[OldYiF0d9CxD start]` 0x277e1c (proxy operation): if `kCFProxyTypeKey` is present and ≠ `kCFProxyTypeNone`, it runs `XZAEh2mdoaa G304JqT_poF1`,
  which downloads the PAC. The completion block `sub_23A858` sets `proxy_valid=false` + `error_code=NSError.code` on error,
  `proxy_valid=false` + `error_code=<HTTP status>` if the status ≠ 200, and otherwise `proxy_valid = body contains "FindProxyForURL"`. The result is wrapped as `{proxy_settings:{…}}`. **[S]**
* `-[qgWxTQnl K5KDC_Yr]` 0x46c21c builds the proxy model from `kCFProxyType` (prefix stripped), `HostName`, `PortNumber`, `AutoConfigurationURL`,
  `AutoConfigurationJavaScript` and `Username`, and only when type ≠ None. These become the GeoPacket keys `proxy_settings`, `pac_url`, `pac_url_valid`, `proxy_valid`. **[S]**
* `-[Kb9t4KNii Nf2Nfa22]` 0x2ad80c is a per-URL proxy lookup that adds `HTTPProxyUsername`. `-[ZX8dhZcUg3 C7Lp9YZUY|RjJZXYhT]` read the `__SCOPED__` keys filtered by `contains[c] 'en'`. **[S]**
* **RiskSentry `setIsProxy_p:`/`setProxyCode:`/`setProxyServiceId:`** are set in `-[K0dnfizZBos dwr4xcrVX]` and `-[kaCDolHC aNCXN5wqL]`
  when they build `HttpMetrics_Data`. The values come from the HTTP-metric model `eujtnd9OX` (filled in `ycM3VF8L` from the URLSession transaction
  metrics collected by `-[q2w2_98bUs2 URLSession:task:didFinishCollectingMetrics:]`) **[S]**:
  `proxyCode = isProxyConnection`, `isProxy_p = -isProxy` (this is the NSObject proxy check, so it is effectively always NO; a protobuf name clash),
  and `proxyServiceId` = the metric's `transaction` string [G]. The same model is also serialized as dict keys `is_proxy`/`proxy_conn`.

## 3. Mock / simulated location

* `-[RBAMt6NlgdTc A__JHdFSo]` 0x52530 and `-[uD2jXpKoP ks9ooD_U_j_]` 0x35a7b8 serialize CLLocation as `lat,long,acc,alt,age,date,course,speed,
  vertical_accuracy,floor,speed_accuracy,course_accuracy,ellipsoidalAltitude,isProducedByAccessory,isSimulatedBySoftware,ts`
  (`sourceInformation`, "1"/"0"). **[S]**
* `-[mKT4aqHKmk pUJqhnyizF]` (location manager) drops fixes with `isSimulatedBySoftware` **or** `isProducedByAccessory` from the
  trusted set. `-[jTDUOxpfNw bBPskL3PFA]` counts two fixes as equal only if both flags match. **[S]**
* `-[MvGq98WUPp9 dq7hK3kdT]` 0x553900 is a jump test. It compares the current fix with the persisted last-known fix and with the persisted
  **last simulated** fix (`kSuspiciousLocationInfoKey`): `dist = distanceFromLocation`, `speed = dist/|Δt|` (0 if Δt = 0), giving
  `dist_to_last_known_location`, `speed_to_last_known_location`, `dist_to_simulated_location`, `speed_to_simulated_location` (`%.16f`). **[S]**
  `OkxhhhLS`/`Z3amFS0I`/`NarMZIc_` are variants that take fmax over a fix array and persist the result.
* `-[vQyUo02gSQ4 qUiX7uQUT]` 0x196760 checks for **CoreLocation hooking**. The method list from `+[vQyUo02gSQ4 Px58kV0SUSF]` is hex-encoded:
  `-[CLLocationManager startUpdatingLocation|stopUpdatingLocation|location|init|setDelegate:|delegate]`. For each method it takes `method_getImplementation`, then `dladdr`.
  The method is **hooked** if the image path is not under `/System/Library` (excluding `<redacted>` and whitelisted CL symbols) and is not the main executable. It reports
  `{class,isClassMethod,methodName,selector,name,path}`, which becomes `app_hooked`/`hooked_id`. **[S]**
* Speed sanity comes from server config `ios_possible_max_speed`, `ios_converting_loc_age_to_acc_max_speed`, which become GeoPacket `minus_speed`, `minus_max_speed` [G formula].
* The barometer classes `IqaJg5XI` (`barometer`) and `GgoH5amC0ErI` (`relative_barometer`) collect CMAltimeter pressure and altitude
  (`start with altitude:%f pressure:%f records:%ld`). Thresholds are `ios_barometer_data_pressure_threshold` and `ios_barometer_data_altitude_threshold`, and the record limit is
  `ios_barometer_maximum_record`. The altitude-vs-pressure consistency check itself looks server-side [G].

## 4. Jailbreak engine (`k5gV41tvv2D`, run by `tj_DLjBQ` 0x5e64ec)

Each check returns `RaGonvzu{result, Q2WNKhachw = detected_method, apGLXOk8 = fail_path}`. `ImglfTduU` packs them into
`{detected_method, fail_path(_dict), additionals}`, archives and encrypts the result, and it is reported as `jailbreak`/`rooted`. The last status is cached in
NSUserDefaults `gc_latest_jailbreak_status`. When server config is present (`twR8vJUDSge`), the config list set runs plus `Pu871VuVN`. Otherwise the built-in set runs. **[S]**

| code | config variant | built-in variant | test |
|---|---|---|---|
| 0 | `p3fzDk2rDV` 0x10cb64 | `QxT5N0asEP` 0x7ba88 | `access(path,F_OK)==0` on the path list minus the whitelist |
| 1 | `GIUSYm1O` 0x6f16a0 | `AepU24_UOq` 0x11ff9c | NSFileManager `fileExistsAtPath` / enumerate `*.app` |
| 2 | `btPGUvZNaXM1` 0x129dec | `mrAHM0KEZTw` 0x6544a0 | path is a symlink (`check_symbolic`) |
| 3 | `eQZvaRv3` 0x365934 | `IO6QbaSwpbq` 0x95650 | `open()` create outside the sandbox: `/tmp.file`, `/GC.text`, `/root/GC.text`, `/private/GC.text`, `/jb/GC.text` (`check_write`) |
| 5 | `BhndbaSpQRB` 0x2ced20 | `JFvO12xu` 0x3320ac | spawn listed binaries; `ipconfig` gets `ifcount` (`check_spawn`) |
| 6 | `CjLvZRldGnk` 0x5843dc | `QWiqCR3o` 0x575e70 | `_dyld_get_image_name` contains a listed lib, plus a `_dyld_register_func_for_add_image` hook (`sub_5803B8`/dladdr). `/private/preboot/` hits are stored as `gc_rtp_detected_paths` (rootless JB) |
| 7 | `EFiUKqNIyy` 0x19b0b8 | `nJMNSGUjdK` 0x3f6eb4 | `canOpenURL` (via `+[k5gV41tvv2D canOpenURL:]`) on schemes. The integration check `P5KOCRBEffQH VzCPyEJqB` requires `LSApplicationQueriesSchemes` ⊇ {cydia, activator, filza, zbra, sileo, undecimus} |
| (8) | `Pu871VuVN` 0x192518 | | FS-API self-test on its own Documents dir. Selectors are built from hex (`enumeratorAtURL…`, `writeToFile:atomically:`, `fileExistsAtPath:`, `isWritableFileAtPath:`, `contentsOfDirectoryAtPath:error:`, `subpathsOfDirectoryAtPath:error:`, `canOpenURL:`). Deviations indicate hooked file APIs (Shadow/Liberty-style bypass) |

Code 4 does not appear in this build. The other environment collectors are:
`ql49JSh_0F1` (`pP9E8wL7` dlopen/bundle/NSData probes of `ios_get_dlib_info` paths; `oVNef563ep` lib versions; `RUSyg0rrtD` bundle IDs;
`yWEuXNiWhy` checks dladdr against `/usr/lib/substitute-inserter.dylib`), and `rKHkPtxz7KAF`. Its `KB7DIRyATQuX` reads
`/Library/MobileSubstrate/DynamicLibraries/*.plist` Filter Bundles/Executables, which gives `installed_tweaks`/`appHooked`. Its `ba5QKMwzeU` reads
`/var/mobile/Containers/Data/Application/*/…metadata.plist` `MCMMetadataIdentifier`, which gives `installed_apps` (readable only after a sandbox escape).

## 5. Debugger, tamper, emulator and hooking

* **GCDebuggerDetectionOperation = `SQX9IBYpya`** (`start` 0x49cee0). It is gated by a config flag (`gC9IBVHtXfn1 gjbCvOJT8Yy`==1, `ios_enable_debugger_detection`).
  It records `getppid` and then runs `TWqsrfefe` (`sysctl{CTL_KERN,KERN_PROC,KERN_PROC_PID,pid}` → `p_flag & P_TRACED 0x800`), `APDm_I8TxiOL`
  (`ioctl(1, TIOCGWINSZ)==0`, "LLDB attached by ioctl") and `oCqRcvoX` (`isatty(1)`). It also reads the executable's cryptid through `ZX8dhZcUg3 ZA4pMM3Kapr`
  (which parses the FAT/MH_MAGIC_64 file for LC_ENCRYPTION_INFO). The result goes to GeoPacket `process_debugged`. `+[ZhAK3ER6 GBPGPRdW]` is the same P_TRACED test, used for `is_debug`. **[S]**
* `sub_2D0368` reads image 0's `LC_ENCRYPTION_INFO(_64)` as `{isEncrypted,cryptid,cryptoff,cryptsize}`. `sub_11B058` stats the executable and checks that
  `_CodeSignature/CodeResources` exists and its size, plus exec mode and mtime (re-sign detection). **[S]**
* `KJ4HERlo vaapBRa4Za5_` 0x1a1dec is a Secure Enclave probe (key `com.gc.se.check.v1.E3A1F4C2-…`). It does gen/sign/verify/encrypt/decrypt/delete, and a failed verify yields `tamper`. **[S]**
* Emulator and simulator checks: `ZhAK3ER6 yXJ6YA_gTV` (arch is x86_64/i386 → `is_simulator`), `pV1mtbAuc7c CIbnKK9XUUy_` (receipt path contains `CoreSimulator`/`XCTestDevices` → Simulator, `/sandboxReceipt` → Sandbox, else AppStore),
  `ZhAK3ER6 h0zm9jmz` (`SC_Info` present and no `embedded.mobileprovision` → from App Store), `RciZBoFQPk` (`ios_on_mac`). `GCCrashMonitor C0CPsSzs` reports
  `is_debug,is_simulator,is_app_extension,is_from_appstore,appstore_receipt_type,apple_platform,deployment_type,device_simulator_model`. **[S]**
* **Inline and ObjC hook scan:** `D8vpKXa3 EPhFs8nOJyOV` 0x130e24 builds a sorted dyld image map. `sub_2AF274` uses dlsym/dladdr to find which image owns
  `dlsym, dladdr, dyld_get_active_platform, sysctlbyname, sysctl, uname, getenv`. `sub_75030` does the same for ObjC IMPs (`class_getImageName`).
  `sub_58770C` holds the tables of expected images (libsystem_c/kernel/pthread, dyld, libobjc, libRPAC, MainThreadChecker, CF, CFNetwork, Foundation,
  CoreLocation, CoreMotion, Security, UIKitCore). Output is `{name,min,max,size,mt}` plus `chase`/`fwpt`, which feeds `hooked_id`/`app_hooked`. `kGCHookingDataInfo` is persisted
  (`iKOrTElh c4GT3biqP/zNFNDq4frzH/K8Q5Y_YqPpNp`). Config keys: `ios_enable_rasp_hooking`, `ios_app_hooked`. **[S]**
* **GCReverseEngineeringDetectionOperation = `QrOrh7Npq`**: `VwKocisJv0LK` matches loaded dylib names against a config list. `DNgblkrtXnnc` takes a config port
  range `[a,b]` and does a TCP `connect` to 127.0.0.1 (octets from `off_837A78`) for each port, with an optional fast probe `ObtFanF4D5` (0.1 s); this is aimed at frida-server / debugserver.
  `-[N0WCdI7M K_8dem_qKoj]` reports the full `dyld_image_list` (`ios_enable_collect_dyld_image_list_field`). **[S]**
* **Native RASP core `+[xLd2HhMPC z1MH5mNw]` 0x520b94** has about 50K asm lines and Hex-Rays gives empty output. It contains 354 `BLR X8` calls through an API table
  (`off_8B52A0`/`off_8B5328`, resolved by the dlsym/`fopen` resolver `sub_74AC10`), `fopen`, and every raw `SVC #0x80` from the map in
  0x524918..0x550e68. The mvgmap emulation shows 2× `sysctl` (namelen 2), 2× `__mac_syscall(buf@0x8C4B80, 2)` (a sandbox/AMFI policy query, policy name built at runtime) and 8 dynamic
  syscalls (numbers come from obfuscated arithmetic; the map's `unlink` label is an artefact of the 256-step limit) **[E/G]**. It references
  `GCAppAttestChallengeInfo`, so the core produces native integrity and App Attest state in `qword_8C56E0`. `sub_740F08`/0x745634 (Swift) does another `__mac_syscall`. **[E]**
  The other ~30 `svc` sites are generic `MOV X16,Xn; SVC` syscall stubs (`sub_381E4`, `sub_3FCB0`, …).
* `thread_get_state` (`sub_66E100`) belongs to the Mach-exception **crash reporter** (`GCMachExceptionHandler`), not to anti-debugging. **[S]**
* `sub_382378` refuses to encrypt with "Failed to encrypt due to mocking!" (crypto-mock guard) [S/G].

## 6. Device fingerprint via sysctl (`+[gtrLuv4udr …]`, every `sysctlbyname` caller)

`ATJCCap19R` 0x2f0568 builds a short-key dict that includes the tamper-relevant keys `kern.bootargs`→`kn.ba`, `kern.secure_kernel`→`kn.sk`, `kern.securelevel`→`kn.sl`
and `kern.bootfile`→`kn.bf`. It also covers `hw.*`, `cpu.*`, caches, memory, `vm.*`, `bus.*` and `kern.*` identity (ostype, osrelease, osversion, version, uuid, hostname, hostid, aslr, coredump, argmax).
`eEnp9J3m` builds a subset, and `rhWCMD6b`/`oD5OumnBahh` add mem/swap via host_statistics64. The helpers are `YkWrudSQZe` (u64), `HODI53Gk` (string), `vM32Z6w7dbO`, `o15R6typiW` and `rF6dAhCagj`. **[S]**
Other fingerprint sources: `uname` (`N0WCdI7M Z2oQ9mFNHPS_`), `hw.model` (`alz5wUDbY8HU`), and the process list from KERN_PROC_ALL `p_comm` (`ACfuKbHqkksK HplvsEgN9x`, `running_processes`).

## 7. Payloads

* **GeoPacket** (legacy engine packet, built by `-[gCHo20Xj gG5t7Q3sy]` 0x5fffcc; the decompile did not finish within budget, so keys are taken from its string xrefs **[S]**):
  `vpn_connection, is_vpn_connected, nw_vpn, system_vpn, proxy_settings, pac_url, pac_url_valid, process_debugged, app_hooked, hooked_id,
  jailbreak, rooted, tamper, anti_spoof, simulation, simulated_location, dist_to_simulated_location, speed_to_simulated_location, minus_speed,
  minus_max_speed, dyld_image_list, cache_root_volume_names, connected_wifi, carrier, cell_ip, debug, speed, course, …`
* **RiskSentry** protobuf (`RiskSentryInnerRequest`). Builders are `-[<cls> dwr4xcrVX]`. The main one is `K0dnfizZBos`, which fills CommonFields, LocationData
  (with `isSimulatedBySoftware`, `isProducedByAccessory`, `isPreciseLocation`), HttpMetrics (isProxy_p, proxyCode, proxyServiceId), Ping/Stun/WebSocket metrics, LatencyData and
  DeviceConnectionType. Other builders: `pOXK2vBgyhJ` ConnectedWifiData, `yu7PO9aT` FileSystemInfo, `myyfZyZNqt` NtpData, `VGbcifOQcUz6`/`py2o7eIU9G6t`
  DeviceInfo, `pE6LBZYrMpW9` OsInfo, `K50BUov2fCf6` AppInfo+Permissions, `xzzYI7NDF` InteractionData, `Nt2yRC3buj` EncryptionInfo.
  **`VpnData`, `LocationIntegrityScan` (`isSpoofed`), `NetworkInfo` and `WifiApsData` exist only as descriptors. No code references their classes in this build (v2.10.0).** **[S]**

```mermaid
flowchart LR
  subgraph Collectors
    VPN["VPN: __SCOPED__ utun/ipsec/ppp<br/>W5LrgKF0P, JR65AVj_ EC1SEbI9"]
    PATH["nw_path monitor / iface type<br/>P08bN_cnjjh, DPHAON4h"]
    IFA["getifaddrs en0/pdp_ip0/anpi0<br/>YduilTFT, JR65AVj_ VBXCHu0IypyH"]
    PRX["Proxy + PAC FindProxyForURL<br/>OldYiF0d9CxD, qgWxTQnl"]
    HTTPM["URLSession transaction metrics<br/>q2w2_98bUs2 -> eujtnd9OX"]
    LOC["CLLocation + sourceInformation<br/>RBAMt6NlgdTc, mKT4aqHKmk"]
    JUMP["jump vs last-known / simulated<br/>MvGq98WUPp9"]
    CLHOOK["CLLocationManager IMP owner<br/>vQyUo02gSQ4"]
    BARO["CMAltimeter<br/>IqaJg5XI, GgoH5amC0ErI"]
    JB["JB engine k5gV41tvv2D methods 0-7<br/>+ ql49JSh_0F1, rKHkPtxz7KAF"]
    DBG["Debugger SQX9IBYpya<br/>P_TRACED, TIOCGWINSZ, isatty, cryptid"]
    HOOK["dyld/dlsym/IMP image map<br/>D8vpKXa3, QrOrh7Npq ports/libs"]
    SE["SecureEnclave probe KJ4HERlo<br/>codesign sub_11B058"]
    RASP["native RASP xLd2HhMPC z1MH5mNw<br/>raw svc sysctl/__mac_syscall, AppAttest"]
    SYS["sysctlbyname fingerprint<br/>gtrLuv4udr"]
    WIFI["SSID/BSSID CN + NEHotspot<br/>JR65AVj_ yDeyMLEKW, pJ06oVQn"]
    LAT["ping/stun/websocket/ntp"]
  end
  subgraph Features
    F1["vpn_connected / protocols / nw_vpn"]
    F2["proxy_settings / pac_url_valid / proxy_valid"]
    F3["isSimulatedBySoftware / isProducedByAccessory<br/>dist_/speed_to_simulated_location"]
    F4["jailbreak{detected_method,fail_path} / rooted"]
    F5["process_debugged / is_debug / is_simulator"]
    F6["app_hooked / hooked_id / tamper / dyld_image_list"]
    F7["device/os fingerprint, kn.ba kn.sk"]
    F8["connected wifi, cell_ip, iface table"]
    F9["Http/Ping/Stun/WS metrics, isProxy_p, proxyCode"]
  end
  VPN-->F1; PATH-->F1; IFA-->F8; PRX-->F2; HTTPM-->F9; LOC-->F3; JUMP-->F3; CLHOOK-->F6; BARO-->F3
  JB-->F4; DBG-->F5; HOOK-->F6; SE-->F6; RASP-->F6; SYS-->F7; WIFI-->F8; LAT-->F9
  F1-->GP["GeoPacket (gCHo20Xj gG5t7Q3sy)<br/>encrypted -> GeoEngine"]
  F2-->GP; F3-->GP; F4-->GP; F5-->GP; F6-->GP; F8-->GP
  F3-->RS["RiskSentryInnerRequest protobuf<br/>K0dnfizZBos et al. dwr4xcrVX<br/>GCRiskSentryDataPool -> AES/RSA -> RiskSentry"]
  F7-->RS; F8-->RS; F9-->RS
```

## 8. Catalog

(Generated from `det_tools/catalog.py`. EA `0x0` = resolved by name in `detections_apply.py`.)

| id | ea | function | reads | condition | reports | conf |
|---|---|---|---|---|---|---|
| VPN-1 | `0x7c8ec` | `-[W5LrgKF0P igmj1O2ZlH5]` | CFNetworkCopySystemProxySettings()['__SCOPED__'] keys (interface names) | any key rangeOfString 'utun' \| 'ipsec' \| 'ppp' != NSNotFound | {vpn_connected:'0/1', protocols:'k1,k2'} -> GeoPacket vpn_connection / is_vpn_connected (W5LrgKF0P fBQ8NfvrmZv serializes as co/prtcs) | S |
| VPN-2 | `0x2c6468` | `-[JR65AVj_ EC1SEbI9]` | same as VPN-1 (__SCOPED__ keys) | utun\|ipsec\|ppp substring | {vpn_connected:NSNumber, protocols:NSArray} -> network-info dict key 'vpn_settings' | S |
| VPN-3 | `0x272d00` | `-[P08bN_cnjjh UGBuzFCURgwz]` | nw_path_monitor (all interfaces) + dispatch timer | gated by config ios_detect_vpn_by_path_monitor; path interface type 'other' (utun) => VPN | GeoPacket nw_vpn / system_vpn [G: exact key mapping] | S/G |
| VPN-4 | `0x3ce98` | `-[DPHAON4h Xxlzw4G6K]` | nw_path_uses_interface_type(wired/wifi/cellular/other/loopback), nw_path_get_status, nw_path_enumerate_interfaces names | wired->3, wifi->2, cellular(status!=3)->1; else enumerate ifaces: 'en0'->3, 'en*'->2, 'pdp_ip*'->1; unsatisfied->0 | RiskSentry DeviceConnectionType / CommonFields.isCellular,isExpensiveInterface | S |
| NET-1 | `0x65e18c` | `-[JR65AVj_ VBXCHu0IypyH]` | getifaddrs: every ifa (name, family, addr, netmask, dst, flags) + if_data (ipkts/opkts/ibytes/obytes/mtu/baudrate/lastchange/colls/ierrs/oerrs/iqdrops/imcasts/omcasts/noproto) | none (inventory); key '<ifname>/<proto>_<addr>/<dst>' | interface table -> GeoPacket interface_addresses / nw_ifs (ios_216_nw_ifs_cell_ip_max_record) [G key] | S |
| NET-2 | `0x27fec4` | `-[YduilTFT ZLHywLhMm0sc]` | getifaddrs AF_INET / AF_INET6 address of named interface (en0 / pdp_ip0 callers) | ifa_name == arg && family==2 (or 30 if ipv6 flag) | local IP strings (wifi ip / cell ip) -> cell_ip, local ip fields | S |
| NET-3 | `0x3c10ec` | `-[YduilTFT DIu0mJq3wf5]` | getifaddrs names | ifa_name hasPrefix(arg) | array of per-interface dicts | S |
| NET-4 | `0x421fb8` | `-[yqjLdTRfbn JWj6QxjYB]` | getifaddrs 'anpi0' AF_INET6; fallback nw interface list entry p=='anpi0/ipv6' | name hasPrefix 'anpi0' && addr hasPrefix 'fe80:' | Apple NCM/USB (anpi0) link-local IPv6 -> device/network fingerprint (tethered-to-Mac indicator) [G use] | S |
| NET-5 | `0x46f888` | `-[ZX8dhZcUg3 RjJZXYhT]` | CFNetworkCopySystemProxySettings()['__SCOPED__'] keys | filter SELF contains[c] 'en'; prefers 'en0' | primary wifi interface name | S |
| NET-6 | `0x5d3994` | `-[JR65AVj_ yDeyMLEKW]` | CNCopySupportedInterfaces + CNCopyCurrentNetworkInfo | - | SSID_info (SSID/BSSID) -> 'SSID_info' / connected_wifi | S |
| NET-7 | `0x26ec48` | `-[JR65AVj_ tQqYoxDsSS]` | SSID_info, vpn_settings(VPN-2), dns_addresses(YduilTFT weprVQqNNM), proxy_settings(PRX-1) | each part gated by config flag (==1 disables) | dict {proxy_settings, SSID_info, vpn_settings, dns_addresses} | S |
| NET-8 | `0x4040d0` | `-[pJ06oVQn QgGMCAm5FC]` | config_value notification | config_value contains 'wifi_ne' | triggers NEHotspotNetwork fetch (ssid,bssid,signal,secure type) -> RiskSentry ConnectedWifiData (pOXK2vBgyhJ builder) | S |
| NET-9 | `0x1a8b14` | `-[i5TgNxcJ1c6w x_Lzv1if]` | SSID_info | - | GeoPacket wifi / connected_wifi | G |
| PRX-1 | `0x19158` | `-[JR65AVj_ proxySettings]` | CFNetworkCopySystemProxySettings + CFNetworkCopyProxiesForURL(https://www.google.com) | first proxy dict (or nil) | network-info 'proxy_settings' | S |
| PRX-2 | `0x4b0668` | `-[OldYiF0d9CxD N8TrBFhrdVp]` | same, https://www.google.com | first proxy dict (or {}) | proxy op result 'proxy_settings' | S |
| PRX-3 | `0x277e1c` | `-[OldYiF0d9CxD start]` | PRX-2 result kCFProxyTypeKey | type length>0 && != kCFProxyTypeNone -> XZAEh2mdoaa (PAC/validation) else optional extra lookups | proxy_settings + proxy_valid/pac_url(_valid) | S |
| PRX-4 | `0x23a858` | `sub_23A858 (block)` | HTTP GET of PAC URL (kCFProxyAutoConfigurationURLKey) | error -> proxy_valid=false,error_code=err.code; HTTP status!=200 -> false,error_code=status; else proxy_valid = body contains 'FindProxyForURL' | proxy_settings.{proxy_valid,error_code} ('pac_file_request_error') | S |
| PRX-5 | `0x46c21c` | `-[qgWxTQnl K5KDC_Yr]` | proxy dict kCFProxyType/HostName/PortNumber/AutoConfigurationURL/AutoConfigurationJavaScript/Username | type != kCFProxyTypeNone | proxy model (type stripped of 'kCFProxyType', host, port, pac_url, pac_js, user) | S |
| PRX-6 | `0x2ad80c` | `-[Kb9t4KNii Nf2Nfa22]` | CFNetworkCopyProxiesForURL(arg) + HTTPProxyUsername | first proxy is NSDictionary | proxy dict + kCFProxyUsernameKey (used for request routing) | S |
| PRX-7 | `0x464a20` | `-[ZX8dhZcUg3 C7Lp9YZUY]` | __SCOPED__ keys | SELF contains[c] 'en' | interface list | S |
| PRX-8 | `0x12e1ac` | `-[eujtnd9OX HznodUHNpM0d] / ycM3VF8L 0x?` | NSURLSessionTaskTransactionMetrics (via q2w2_98bUs2 URLSession:task:didFinishCollectingMetrics:) isProxyConnection, isReusedConnection, isCellular, isExpensive, tls, timings | - | HttpMetrics_Data.proxyCode = isProxyConnection; isProxy_p = -isProxy (NSObject; always NO on real objects); proxyServiceId = 'transaction' string; dict keys is_proxy / proxy_conn | S |
| PRX-9 | `0x0` | `-[K0dnfizZBos dwr4xcrVX]` | metric models | - | RiskSentryInnerRequest_HttpMetrics_Data: setIsProxy_p:/setProxyCode:/setProxyServiceId:/setIsCellular:/setIsExpensiveInterface:; LocationData; Ping/Stun/WebSocket metrics | S |
| LOC-1 | `0x52530` | `-[RBAMt6NlgdTc A__JHdFSo]` | CLLocation lat/long/acc/alt/age/date/course/speed/vertical_accuracy/floor/speed_accuracy/course_accuracy/ellipsoidalAltitude/sourceInformation | - | location dict incl. isSimulatedBySoftware, isProducedByAccessory ('1'/'0') -> GeoPacket location; RS LocationData | S |
| LOC-2 | `0x35a7b8` | `-[uD2jXpKoP ks9ooD_U_j_]` | same as LOC-1 (second packet path) | - | same keys | S |
| LOC-3 | `0x0` | `-[mKT4aqHKmk pUJqhnyizF]` | CLLocation.sourceInformation | drops locations with isSimulatedBySoftware==1 or isProducedByAccessory==1 from the 'good' set | simulated fixes are not used as the reported fix (kept for LOC-5) | S |
| LOC-4 | `0x41a038` | `-[i5TgNxcJ1c6w GSIFPPpB21P]` | current location + sourceInformation | stores kLastKnownLocationInfoKey; simulated flags | persisted last-known / suspicious location (kSuspiciousLocationInfoKey) | S/G |
| LOC-5 | `0x553900` | `-[MvGq98WUPp9 dq7hK3kdT]` | current fix vs stored last-known and stored simulated location (lat,long,ts ms) | dist = CLLocation distanceFromLocation; speed = dist/\|dt\| (0 if dt==0) | dist_to_last_known_location, speed_to_last_known_location, dist_to_simulated_location, speed_to_simulated_location ('%.16f') | S |
| LOC-6 | `0x282f60` | `-[MvGq98WUPp9 OkxhhhLS]` | array of fixes vs last known | fmax over deltas | dist/speed_to_last_known_location | S |
| LOC-7 | `0x0` | `-[MvGq98WUPp9 Z3amFS0I]/NarMZIc_` | as LOC-5 | - | writes kSuspiciousLocationInfoKey dict | S |
| LOC-8 | `0x4293f8` | `-[jTDUOxpfNw nu0OAUpkZnB] / bBPskL3PFA` | two CLLocations incl. sourceInformation | equal iff coords/acc/... and isProducedByAccessory and isSimulatedBySoftware equal | RS DataPool change detection | S |
| LOC-9 | `0x0` | `config ios_possible_max_speed / ios_converting_loc_age_to_acc_max_speed` | speed thresholds (server config) | speed > max -> GeoPacket minus_speed / minus_max_speed [G exact formula] | minus_speed, minus_max_speed | G |
| LOC-10 | `0x196760` | `-[vQyUo02gSQ4 qUiX7uQUT]` | class_get(Instance\|Class)Method + method_getImplementation + dladdr | IMP image not under /System/Library (and sname not '<redacted>' / not whitelisted CLLocationManager sym) and not main executable => hooked | per-method {class,isClassMethod,methodName,selector,name(dli_sname),path(dli_fname)}; list from +[vQyUo02gSQ4 Px58kV0SUSF]: -[CLLocationManager startUpdatingLocation\|stopUpdatingLocation\|location\|init\|setDelegate:\|delegate] -> app_hooked/hooked_id | S |
| LOC-11 | `0x0` | `GgoH5amC0ErI / IqaJg5XI` | CMAltimeter relative altitude / absolute altitude, pressure | thresholds ios_barometer_data_pressure_threshold / ios_barometer_data_altitude_threshold; max records ios_barometer_maximum_record | GeoPacket barometer / relative_barometer, ellipsoidalAltitude for consistency (server-side) [G comparator] | S/G |
| DBG-1 | `0x49cee0` | `-[SQX9IBYpya start]` | getpid/getppid, TWqsrfefe, APDm_I8TxiOL, oCqRcvoX, ZX8dhZcUg3 ZA4pMM3Kapr | gated by config flag (gC9IBVHtXfn1 gjbCvOJT8Yy, ios_enable_debugger_detection); result m_VwA25s{ppid, P_TRACED, tty\|ioctl, cryptid} | process_debugged (GeoPacket); log 'App encrypted status' | S |
| DBG-2 | `0x303820` | `-[SQX9IBYpya TWqsrfefe]` | sysctl {CTL_KERN,KERN_PROC,KERN_PROC_PID,pid} kinfo_proc (648 B) | p_flag & P_TRACED(0x800) | debugged bool | S |
| DBG-3 | `0x3fab1c` | `-[SQX9IBYpya APDm_I8TxiOL]` | ioctl(1, TIOCGWINSZ 0x40087468) | == 0 (stdout is a terminal => LLDB/console attached) | part of debugged bool | S |
| DBG-4 | `0x32ed24` | `-[SQX9IBYpya oCqRcvoX]` | isatty(1) | != 0 | part of debugged bool | S |
| DBG-5 | `0x559e50` | `+[ZhAK3ER6 GBPGPRdW]` | sysctl KERN_PROC_PID(getpid) | P_TRACED | crash/device info is_debug | S |
| DBG-6 | `0x64d374` | `-[ZX8dhZcUg3 ZA4pMM3Kapr]` | main executable file: FAT (0xCAFEBABE) / MH_MAGIC_64, LC_ENCRYPTION_INFO(_64) | cryptid==0 => decrypted/resigned | App encrypted status | S |
| DBG-7 | `0x2d0368` | `sub_2D0368` | _dyld_get_image_header(0) load commands 0x21/0x2C | cryptid != 0 | {isEncrypted,cryptid,cryptoff,cryptsize,architecture,command} | S |
| SIM-1 | `0x443014` | `+[ZhAK3ER6 yXJ6YA_gTV]` | machine arch (PHrJ3Q4PmqA) | == 'x86_64' \|\| 'i386' | is_simulator | S |
| SIM-2 | `0x48eeb4` | `-[pV1mtbAuc7c CIbnKK9XUUy_]` | appStoreReceiptURL path | contains CoreSimulator\|XCTestDevices -> Simulator; hasSuffix /sandboxReceipt -> Sandbox; else AppStore | appstore_receipt_type / deployment_type | S |
| SIM-3 | `0x3f902c` | `+[ZhAK3ER6 h0zm9jmz]` | embedded.mobileprovision, <bundle>/SC_Info | not simulator, not Sandbox, no provisioning profile, SC_Info exists | is_from_appstore | S |
| SIM-4 | `0x699e8` | `+[ZhAK3ER6 RciZBoFQPk]` | NSProcessInfo isiOSAppOnMac | - | apple_platform ios / ios_on_mac | S |
| SIM-5 | `0x55ff48` | `+[GCCrashMonitor C0CPsSzs]` | UIDevice, sysctl, bundle | - | is_debug, is_simulator, is_app_extension, is_from_appstore, appstore_receipt_type, apple_platform, deployment_type, device_simulator_model | S |
| JB-0 | `0x5e64ec` | `-[k5gV41tvv2D tj_DLjBQ]` | - | twR8vJUDSge (config present) -> config-driven set, else built-in set; then Cdh11wq9 aggregates; elapsed time stored | list of RaGonvzu{result,detected_method,fail_path} -> ImglfTduU packs {detected_method, fail_path(_dict), additionals}, encrypted -> jailbreak/rooted | S |
| JB-1 | `0x7ba88` | `-[k5gV41tvv2D QxT5N0asEP]` | path list (encrypted built-in q8ThHSXi_ + config pRu51X2MUJ2C - whitelist We3IPnXq9B) | access(path, F_OK)==0 | method 0, fail_path joined ',' | S |
| JB-1c | `0x10cb64` | `-[k5gV41tvv2D p3fzDk2rDV]` | config path list (ios_path_list_for_jailbreak_detection) | exists | method 0 / config_not_found | S |
| JB-2 | `0x11ff9c` | `-[k5gV41tvv2D AepU24_UOq]` | NSFileManager enumerate '*.app' (file://localhost) | known JB app bundle present | method 1 | S |
| JB-2c | `0x6f16a0` | `-[k5gV41tvv2D GIUSYm1O]` | NSFileManager fileExistsAtPath (config list) | exists | method 1 | S |
| JB-3 | `0x129dec` | `-[k5gV41tvv2D btPGUvZNaXM1]` | attributesOfItemAtPath / symlink check (config list) | path is symbolic link (e.g. /Applications,/Library/Ringtones moved) | method 2 check_symbolic | S |
| JB-3b | `0x6544a0` | `-[k5gV41tvv2D mrAHM0KEZTw]` | built-in list | symlink | method 2 | S |
| JB-4 | `0x365934` | `-[k5gV41tvv2D eQZvaRv3]` | open(path, O_CREAT\|O_WRONLY) outside sandbox; OZ7x7iAO names /tmp.file,/GC.text,/root/GC.text,/private/GC.text,/jb/GC.text | open succeeds => sandbox broken | method 3 check_write {path,error_code} | S |
| JB-4b | `0x95650` | `-[k5gV41tvv2D IO6QbaSwpbq]` | same, built-in | open succeeds | method 3 | S |
| JB-5 | `0x2ced20` | `-[k5gV41tvv2D BhndbaSpQRB]` | spawn of binary list via Mdfpyz2O (posix_spawn-like); 'ipconfig' gets arg 'ifcount' | spawn succeeds (sandbox forbids) | method 5 check_spawn | S |
| JB-5b | `0x3320ac` | `-[k5gV41tvv2D JFvO12xu]` | built-in list | spawn succeeds | method 5 | S |
| JB-6 | `0x5843dc` | `-[k5gV41tvv2D CjLvZRldGnk]` | _dyld_image_count/_dyld_get_image_name vs config lib list (u6HvIqWL + UipoqUG03wfc); also _dyld_register_func_for_add_image(sub_5803B8 dladdr) | image path contains listed lib (CKjJQMG_ArP) | method 6 check_lib + iKOrTElh NAfCr9ZqZoG3 stores /private/preboot/ hits as gc_rtp_detected_paths | S |
| JB-6b | `0x575e70` | `-[k5gV41tvv2D QWiqCR3o]` | built-in lib list | match | method 6 | S |
| JB-7 | `0x19b0b8` | `-[k5gV41tvv2D EFiUKqNIyy]` | canOpenURL (+[k5gV41tvv2D canOpenURL:] 0x448ea0) on scheme list | scheme openable; Info.plist must whitelist cydia, activator, filza, zbra, sileo, undecimus | method 7 check_scheme | S |
| JB-7b | `0x3f6eb4` | `-[k5gV41tvv2D nJMNSGUjdK]` | built-in schemes | openable | method 7 | S |
| JB-8 | `0x192518` | `-[k5gV41tvv2D Pu871VuVN]` | NSFileManager APIs on own Documents dir resolved from hex selector names (enumeratorAtURL..., writeToFile:atomically:, fileExistsAtPath:, isWritableFileAtPath:, contentsOfDirectoryAtPath:error:, subpathsOfDirectoryAtPath:error:, canOpenURL:(app-settings)); writes Documents/cydia | results deviating from expected sandbox behaviour => API hooking (Liberty/Shadow-style bypass) | list {name,ret,err} | S |
| JB-9 | `0x34b844` | `-[ql49JSh_0F1 pP9E8wL7]` | config ios_get_dlib_info paths: dlopen(RTLD_LAZY), NSBundle.allFrameworks bundlePath, NSData contentsOfFile | loadable/present | {lib_path:{name}} or {jailbreak:{lp:level}} | S |
| JB-10 | `0x5f3e08` | `-[ql49JSh_0F1 oVNef563ep]` | config ios_get_version_for_libs | - | {lib_ver:{name}} / {jailbreak:{lv}} | S |
| JB-11 | `0x66a0ec` | `-[ql49JSh_0F1 RUSyg0rrtD]` | NSBundle bundleWithIdentifier (config ios_get_bundle_for_ids) | bundle present | {lib_ids:{name}} / {jailbreak:{li}} | S |
| JB-12 | `0x18e65c` | `-[ql49JSh_0F1 yWEuXNiWhy]` | dladdr of a libc/objc symbol; '/usr/lib/substitute-inserter.dylib' | dli_fname/dli_sname mismatch => substitute | {fname,dli_sname} | S |
| JB-13 | `0x66bd50` | `-[rKHkPtxz7KAF KB7DIRyATQuX]` | /Library/MobileSubstrate/DynamicLibraries/*.plist Filter{Bundles,Executables} | tweak filter targets this app/bundle id | installed_tweaks; appHooked | S |
| JB-14 | `0x5fb024` | `-[rKHkPtxz7KAF ba5QKMwzeU]` | /var/mobile/Containers/Data/Application/*/.com.apple.mobile_container_manager.metadata.plist MCMMetadataIdentifier | readable (sandbox escape) | installed_apps | S |
| JB-15 | `0x169fdc` | `-[rKHkPtxz7KAF start]` | JB-13, JB-14, cellular (CTTelephonyNetworkInfo), interface_addresses, network change monitor | - | tweaks, apps, appHooked, cellularInfo | S |
| JB-16 | `0x479664` | `+[iKOrTElh nNe9H4RWDzRt]` | NSUserDefaults gc_latest_jailbreak_status | - | cached status (+[i5TgNxcJ1c6w fJqNuucWMG] puts 'jailbreak' into crash/solution header) | S |
| JB-17 | `0x6d37f4` | `-[P5KOCRBEffQH VzCPyEJqB]` | Info.plist LSApplicationQueriesSchemes | must contain cydia, activator, filza, zbra, sileo, undecimus | integration error (anti-spoofing feature prerequisite) | S |
| HK-1 | `0x130e24` | `-[D8vpKXa3 EPhFs8nOJyOV]` | all dyld images (header, slide, name) sorted; sub_2AF274 dlsym/dladdr of critical funcs; sub_75030 ObjC IMP owner (class_getImageName) | function / IMP resolves outside its expected image (table sub_58770C: SYS_C,SYS_K,SYS_P,DYLD,OBJC,RPAC,MTC,CF,CFN,FD,CL,CM,SC,UI,Others; funcs dl.sy,dl.ad,dl.pl,sy.scn,sy.sc,sy.un,getenv) | {name,min,max,size,mt} per image + chase (pointer chain) / fwpt -> hooked_id / app_hooked | S |
| HK-2 | `0x58770c` | `sub_58770C` | - | builds lib->code and func->code dictionaries (obfuscated string concat) | codes used by HK-1 | S |
| HK-3 | `0x2c5004` | `-[N0WCdI7M K_8dem_qKoj]` | _dyld_get_image_name for all images | - | comma list -> dyld_image_list (config ios_enable_collect_dyld_image_list_field) | S |
| HK-4 | `0x65c2ec` | `-[QrOrh7Npq VwKocisJv0LK]` | loaded images vs config list | image name contains listed lib (frida-gadget, cynject, libcycript ...) [G list] | GCReverseEngineeringDetectionOperation detected libs | S |
| HK-5 | `0x5f1050` | `-[QrOrh7Npq DNgblkrtXnnc]` | TCP connect to 127.0.0.1 (off_837A78 octets) for config port range '[a,b]'; optional ObtFanF4D5 probe (0.1s) | connect()==0 => port open (frida 27042 etc.) | detected ports list | S |
| HK-6 | `0x47d3d4` | `-[QrOrh7Npq start]` | HK-4 + HK-5 | count>0 -> delegate NeSRpKA7eVEu | IiD1crx_k{libs,ports} | S |
| HK-7 | `0x484c6c` | `-[iKOrTElh c4GT3biqP]` | keychain/defaults kGCHookingDataInfo (encrypted) | - | persisted hooking data (K8Q5Y_YqPpNp clear, zNFNDq4frzH set) | S |
| HK-8 | `0x1a1dec` | `-[KJ4HERlo vaapBRa4Za5_]` | SecKey SE key gen 'com.gc.se.check.v1.E3A1F4C2-…', sign/verify, encrypt/decrypt, delete | verify fails / errors => tamper | {avaiErr,probeErr,keyGenErr,pubKey,sigLen,signErr,tamper,encErr,decErr,verified,keyDelErr} -> 'tamper' | S |
| HK-9 | `0x11b058` | `sub_11B058` | stat(executable), _CodeSignature/CodeResources existence & size, exec mode/mtime | missing/abnormal => resigned/modified | {codeSignatureExists,codeResourcesExists,codeResourcesSize,executableSize,executableMode,executableModificationDate,isValid} | S |
| HK-10 | `0x520b94` | `+[xLd2HhMPC z1MH5mNw]` | indirect API table (off_8B52A0/off_8B5328, 354 BLR), fopen, raw SVC 0x80 (12 sites: 2x sysctl, 2x __mac_syscall, 8 dynamic), GCAppAttestChallengeInfo | not decompilable (50K asm lines); [E] map: sysctl namelen 2, __mac_syscall(buf@0x8C4B80, 2) | App-Attest / native integrity state in qword_8C56E0 | S/E/G |
| HK-11 | `0x382378` | `sub_382378` | - | 'Failed to encrypt due to mocking!' | refuses encryption if crypto mocked | S/G |
| HK-12 | `0x66e100` | `sub_66E100` | thread_get_state, vm_read stack walk | Mach exception handler (crash reporting, not anti-debug) | crash log | S |
| SYS-1 | `0x2f0568` | `+[gtrLuv4udr ATJCCap19R]` | sysctlbyname hw.* cpu.* cache, kern.ostype/osrelease/osrevision/osversion/version/uuid/hostname/domainname/maxproc/maxfiles/nx/secure_kernel/bootargs/bootfile/aslr_generation_ltm/coredump/argmax/securelevel/hostid | - | short-key dict (hw.tt, kn.ba, kn.sk, kn.sl, kn.uid ...) -> DeviceInfo; kern.bootargs/secure_kernel/securelevel are tamper signals | S |
| SYS-2 | `0x2ef148` | `+[gtrLuv4udr eEnp9J3m]` | subset (hw.prd,hw.tgt,kn.ver,kn.or,kn.ob,kn.host,kn.ba,kn.sk,kn.cd,net.*) | - | short dict | S |
| SYS-3 | `0x370078` | `+[gtrLuv4udr rhWCMD6b]` | host_statistics64 + sysctlbyname | - | mem.act/free/used/cmp/wir/inact | S |
| SYS-4 | `0x374068` | `+[gtrLuv4udr oD5OumnBahh]` | vm.swapusage | - | sw.tot/used/free | S |
| SYS-5 | `0x42c1e8` | `+[gtrLuv4udr G8YKhIygWd]` | hw.cputype | - | ARM64/ARM/x86_64/x86 | S |
| SYS-6 | `0x17e7f4` | `+[gtrLuv4udr YkWrudSQZe]` | sysctlbyname(name) u64 | - | string | S |
| SYS-7 | `0x2daed4` | `+[gtrLuv4udr HODI53Gk]` | sysctlbyname string | - | string | S |
| SYS-8 | `0x2eca94` | `+[gtrLuv4udr vM32Z6w7dbO]` | sysctlbyname int | - | string | S |
| SYS-9 | `0x48f298` | `+[gtrLuv4udr o15R6typiW]` | sysctlbyname struct | - | string | S |
| SYS-10 | `0x6dd940` | `+[gtrLuv4udr rF6dAhCagj]` | sysctlbyname size probe + value | - | string | S |
| SYS-11 | `0x11a0c4` | `-[N0WCdI7M alz5wUDbY8HU]` | sysctl {CTL_HW, HW_MODEL} | - | model | S |
| SYS-12 | `0x49e438` | `-[N0WCdI7M Z2oQ9mFNHPS_]` | uname() | - | {sysname,nodename,version,machine,kernel} | S |
| SYS-13 | `0x57e3ac` | `-[ACfuKbHqkksK HplvsEgN9x]` | sysctl KERN_PROC_ALL kinfo_proc p_comm | - | running_processes (GCRunningProcessOperation) | S |
| RS-1 | `0x0` | `-[blmjnC9sLKx dwr4xcrVX] / -[K0dnfizZBos dwr4xcrVX]` | LOC-1 dicts | - | RiskSentry LocationData{lat,lon,acc,verticalAcc,alt,ellipsoidalAltitude,speed,speedAccuracy,course,courseAccuracy,isProducedByAccessory,isSimulatedBySoftware,isPreciseLocation,timestamp} | S |
| RS-2 | `0x0` | `-[pOXK2vBgyhJ dwr4xcrVX]` | NET-8 | - | ConnectedWifiData | S |
| RS-3 | `0x0` | `-[j6ow00dhgu dwr4xcrVX]` | ping/stun/websocket collectors (ios_rs_ping_servers, ios_rs_stun_hosts_latency) | - | LatencyData, PingMetrics{rttMin/Avg/Max/Mdev,packetLoss,ttl}, StunMetrics, WebSocketMetrics, DeviceConnectionType | S |
| RS-4 | `0x0` | `-[yu7PO9aT dwr4xcrVX]` | file entries | - | FileSystemInfo{FileEntry} | S |
| RS-5 | `0x0` | `-[myyfZyZNqt dwr4xcrVX]` | NTP hosts | - | NtpData (clock tamper) | S |
| RS-6 | `0x0` | `RiskSentryInnerRequest_VpnData / LocationIntegrityScan / NetworkInfo / WifiApsData` | - | descriptors present but NO builder references the classes in this build | unused in 2.10.0 payload | S |

## 9. Open items
* `-[gCHo20Xj gG5t7Q3sy]` (GeoPacket key builder) did not finish decompiling in more than 15 min. Feature-to-XML-key wiring above is based on string xrefs only.
* The contents of the jailbreak path, lib and scheme lists come from server config or runtime-decrypted blobs (`nu5lPvPr psffQYynL`); they are not in the binary pools.
* The `xLd2HhMPC z1MH5mNw` syscall numbers and their arguments need a full emulation run (the 256-step limit hit in the mvgmap).
* Exact formulas for `minus_speed`/`minus_max_speed` and the barometer threshold comparator have not been located.
