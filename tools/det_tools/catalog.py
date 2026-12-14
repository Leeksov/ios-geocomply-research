"""Source of truth for re/geo/detections.{csv,md-table} and detections_apply.py.
Run: python3 re/geo/det_tools/catalog.py"""
import csv, os
HERE = os.path.dirname(os.path.abspath(__file__)); OUT = os.path.dirname(HERE)
# (id, area, ea, function, proposed_name, reads, condition, reports, conf)
R = [
# --- VPN / interfaces
("VPN-1","vpn","0x7c8ec","-[W5LrgKF0P igmj1O2ZlH5]","gc_vpn_scoped_proxy_check","CFNetworkCopySystemProxySettings()['__SCOPED__'] keys (interface names)","any key rangeOfString 'utun' | 'ipsec' | 'ppp' != NSNotFound","{vpn_connected:'0/1', protocols:'k1,k2'} -> GeoPacket vpn_connection / is_vpn_connected (W5LrgKF0P fBQ8NfvrmZv serializes as co/prtcs)","S"),
("VPN-2","vpn","0x2c6468","-[JR65AVj_ EC1SEbI9]","gc_netinfo_vpn_settings","same as VPN-1 (__SCOPED__ keys)","utun|ipsec|ppp substring","{vpn_connected:NSNumber, protocols:NSArray} -> network-info dict key 'vpn_settings'","S"),
("VPN-3","vpn","0x272d00","-[P08bN_cnjjh UGBuzFCURgwz]","gc_path_monitor_start_timed","nw_path_monitor (all interfaces) + dispatch timer","gated by config ios_detect_vpn_by_path_monitor; path interface type 'other' (utun) => VPN","GeoPacket nw_vpn / system_vpn [G: exact key mapping]","S/G"),
("VPN-4","vpn","0x3ce98","-[DPHAON4h Xxlzw4G6K]","gc_path_connection_type","nw_path_uses_interface_type(wired/wifi/cellular/other/loopback), nw_path_get_status, nw_path_enumerate_interfaces names","wired->3, wifi->2, cellular(status!=3)->1; else enumerate ifaces: 'en0'->3, 'en*'->2, 'pdp_ip*'->1; unsatisfied->0","RiskSentry DeviceConnectionType / CommonFields.isCellular,isExpensiveInterface","S"),
("NET-1","network","0x65e18c","-[JR65AVj_ VBXCHu0IypyH]","gc_ifaddrs_full_table","getifaddrs: every ifa (name, family, addr, netmask, dst, flags) + if_data (ipkts/opkts/ibytes/obytes/mtu/baudrate/lastchange/colls/ierrs/oerrs/iqdrops/imcasts/omcasts/noproto)","none (inventory); key '<ifname>/<proto>_<addr>/<dst>'","interface table -> GeoPacket interface_addresses / nw_ifs (ios_216_nw_ifs_cell_ip_max_record) [G key]","S"),
("NET-2","network","0x27fec4","-[YduilTFT ZLHywLhMm0sc]","gc_ifaddr_for_name","getifaddrs AF_INET / AF_INET6 address of named interface (en0 / pdp_ip0 callers)","ifa_name == arg && family==2 (or 30 if ipv6 flag)","local IP strings (wifi ip / cell ip) -> cell_ip, local ip fields","S"),
("NET-3","network","0x3c10ec","-[YduilTFT DIu0mJq3wf5]","gc_ifaddrs_with_prefix","getifaddrs names","ifa_name hasPrefix(arg)","array of per-interface dicts","S"),
("NET-4","network","0x421fb8","-[yqjLdTRfbn JWj6QxjYB]","gc_anpi0_linklocal_ipv6","getifaddrs 'anpi0' AF_INET6; fallback nw interface list entry p=='anpi0/ipv6'","name hasPrefix 'anpi0' && addr hasPrefix 'fe80:'","Apple NCM/USB (anpi0) link-local IPv6 -> device/network fingerprint (tethered-to-Mac indicator) [G use]","S"),
("NET-5","network","0x46f888","-[ZX8dhZcUg3 RjJZXYhT]","gc_primary_en_iface","CFNetworkCopySystemProxySettings()['__SCOPED__'] keys","filter SELF contains[c] 'en'; prefers 'en0'","primary wifi interface name","S"),
("NET-6","network","0x5d3994","-[JR65AVj_ yDeyMLEKW]","gc_ssid_info_cn","CNCopySupportedInterfaces + CNCopyCurrentNetworkInfo","-","SSID_info (SSID/BSSID) -> 'SSID_info' / connected_wifi","S"),
("NET-7","network","0x26ec48","-[JR65AVj_ tQqYoxDsSS]","gc_collect_network_settings","SSID_info, vpn_settings(VPN-2), dns_addresses(YduilTFT weprVQqNNM), proxy_settings(PRX-1)","each part gated by config flag (==1 disables)","dict {proxy_settings, SSID_info, vpn_settings, dns_addresses}","S"),
("NET-8","network","0x4040d0","-[pJ06oVQn QgGMCAm5FC]","gc_wifi_ne_event","config_value notification","config_value contains 'wifi_ne'","triggers NEHotspotNetwork fetch (ssid,bssid,signal,secure type) -> RiskSentry ConnectedWifiData (pOXK2vBgyhJ builder)","S"),
("NET-9","network","0x1a8b14","-[i5TgNxcJ1c6w x_Lzv1if]","gc_ssid_info_xml","SSID_info","-","GeoPacket wifi / connected_wifi","G"),
# --- Proxy
("PRX-1","proxy","0x19158","-[JR65AVj_ proxySettings]","gc_proxy_for_google","CFNetworkCopySystemProxySettings + CFNetworkCopyProxiesForURL(https://www.google.com)","first proxy dict (or nil)","network-info 'proxy_settings'","S"),
("PRX-2","proxy","0x4b0668","-[OldYiF0d9CxD N8TrBFhrdVp]","gc_proxy_op_settings","same, https://www.google.com","first proxy dict (or {})","proxy op result 'proxy_settings'","S"),
("PRX-3","proxy","0x277e1c","-[OldYiF0d9CxD start]","gc_proxy_operation_start","PRX-2 result kCFProxyTypeKey","type length>0 && != kCFProxyTypeNone -> XZAEh2mdoaa (PAC/validation) else optional extra lookups","proxy_settings + proxy_valid/pac_url(_valid)","S"),
("PRX-4","proxy","0x23a858","sub_23A858 (block)","gc_pac_download_cb","HTTP GET of PAC URL (kCFProxyAutoConfigurationURLKey)","error -> proxy_valid=false,error_code=err.code; HTTP status!=200 -> false,error_code=status; else proxy_valid = body contains 'FindProxyForURL'","proxy_settings.{proxy_valid,error_code} ('pac_file_request_error')","S"),
("PRX-5","proxy","0x46c21c","-[qgWxTQnl K5KDC_Yr]","gc_proxy_model_from_dict","proxy dict kCFProxyType/HostName/PortNumber/AutoConfigurationURL/AutoConfigurationJavaScript/Username","type != kCFProxyTypeNone","proxy model (type stripped of 'kCFProxyType', host, port, pac_url, pac_js, user)","S"),
("PRX-6","proxy","0x2ad80c","-[Kb9t4KNii Nf2Nfa22]","gc_proxy_for_url_with_user","CFNetworkCopyProxiesForURL(arg) + HTTPProxyUsername","first proxy is NSDictionary","proxy dict + kCFProxyUsernameKey (used for request routing)","S"),
("PRX-7","proxy","0x464a20","-[ZX8dhZcUg3 C7Lp9YZUY]","gc_scoped_en_ifaces","__SCOPED__ keys","SELF contains[c] 'en'","interface list","S"),
("PRX-8","proxy","0x12e1ac","-[eujtnd9OX HznodUHNpM0d] / ycM3VF8L 0x?","gc_http_metric_model","NSURLSessionTaskTransactionMetrics (via q2w2_98bUs2 URLSession:task:didFinishCollectingMetrics:) isProxyConnection, isReusedConnection, isCellular, isExpensive, tls, timings","-","HttpMetrics_Data.proxyCode = isProxyConnection; isProxy_p = -isProxy (NSObject; always NO on real objects); proxyServiceId = 'transaction' string; dict keys is_proxy / proxy_conn","S"),
("PRX-9","proxy","0x0","-[K0dnfizZBos dwr4xcrVX]","gc_rs_build_request_main","metric models","-","RiskSentryInnerRequest_HttpMetrics_Data: setIsProxy_p:/setProxyCode:/setProxyServiceId:/setIsCellular:/setIsExpensiveInterface:; LocationData; Ping/Stun/WebSocket metrics","S"),
# --- Location / mock
("LOC-1","location","0x52530","-[RBAMt6NlgdTc A__JHdFSo]","gc_location_to_dict","CLLocation lat/long/acc/alt/age/date/course/speed/vertical_accuracy/floor/speed_accuracy/course_accuracy/ellipsoidalAltitude/sourceInformation","-","location dict incl. isSimulatedBySoftware, isProducedByAccessory ('1'/'0') -> GeoPacket location; RS LocationData","S"),
("LOC-2","location","0x35a7b8","-[uD2jXpKoP ks9ooD_U_j_]","gc_location_to_dict2","same as LOC-1 (second packet path)","-","same keys","S"),
("LOC-3","location","0x0","-[mKT4aqHKmk pUJqhnyizF]","gc_filter_trusted_locations","CLLocation.sourceInformation","drops locations with isSimulatedBySoftware==1 or isProducedByAccessory==1 from the 'good' set","simulated fixes are not used as the reported fix (kept for LOC-5)","S"),
("LOC-4","location","0x41a038","-[i5TgNxcJ1c6w GSIFPPpB21P]","gc_store_last_known_loc","current location + sourceInformation","stores kLastKnownLocationInfoKey; simulated flags","persisted last-known / suspicious location (kSuspiciousLocationInfoKey)","S/G"),
("LOC-5","location","0x553900","-[MvGq98WUPp9 dq7hK3kdT]","gc_loc_jump_vs_last_and_simulated","current fix vs stored last-known and stored simulated location (lat,long,ts ms)","dist = CLLocation distanceFromLocation; speed = dist/|dt| (0 if dt==0)","dist_to_last_known_location, speed_to_last_known_location, dist_to_simulated_location, speed_to_simulated_location ('%.16f')","S"),
("LOC-6","location","0x282f60","-[MvGq98WUPp9 OkxhhhLS]","gc_loc_jump_vs_last","array of fixes vs last known","fmax over deltas","dist/speed_to_last_known_location","S"),
("LOC-7","location","0x0","-[MvGq98WUPp9 Z3amFS0I]/NarMZIc_","gc_loc_jump_persist","as LOC-5","-","writes kSuspiciousLocationInfoKey dict","S"),
("LOC-8","location","0x4293f8","-[jTDUOxpfNw nu0OAUpkZnB] / bBPskL3PFA","gc_location_equal","two CLLocations incl. sourceInformation","equal iff coords/acc/... and isProducedByAccessory and isSimulatedBySoftware equal","RS DataPool change detection","S"),
("LOC-9","location","0x0","config ios_possible_max_speed / ios_converting_loc_age_to_acc_max_speed","-","speed thresholds (server config)","speed > max -> GeoPacket minus_speed / minus_max_speed [G exact formula]","minus_speed, minus_max_speed","G"),
("LOC-10","location","0x196760","-[vQyUo02gSQ4 qUiX7uQUT]","gc_method_hook_check","class_get(Instance|Class)Method + method_getImplementation + dladdr","IMP image not under /System/Library (and sname not '<redacted>' / not whitelisted CLLocationManager sym) and not main executable => hooked","per-method {class,isClassMethod,methodName,selector,name(dli_sname),path(dli_fname)}; list from +[vQyUo02gSQ4 Px58kV0SUSF]: -[CLLocationManager startUpdatingLocation|stopUpdatingLocation|location|init|setDelegate:|delegate] -> app_hooked/hooked_id","S"),
("LOC-11","location","0x0","GgoH5amC0ErI / IqaJg5XI","gc_barometer_feature","CMAltimeter relative altitude / absolute altitude, pressure","thresholds ios_barometer_data_pressure_threshold / ios_barometer_data_altitude_threshold; max records ios_barometer_maximum_record","GeoPacket barometer / relative_barometer, ellipsoidalAltitude for consistency (server-side) [G comparator]","S/G"),
# --- Debugger / env
("DBG-1","debugger","0x49cee0","-[SQX9IBYpya start]","GCDebuggerDetectionOperation_start","getpid/getppid, TWqsrfefe, APDm_I8TxiOL, oCqRcvoX, ZX8dhZcUg3 ZA4pMM3Kapr","gated by config flag (gC9IBVHtXfn1 gjbCvOJT8Yy, ios_enable_debugger_detection); result m_VwA25s{ppid, P_TRACED, tty|ioctl, cryptid}","process_debugged (GeoPacket); log 'App encrypted status'","S"),
("DBG-2","debugger","0x303820","-[SQX9IBYpya TWqsrfefe]","gc_dbg_p_traced","sysctl {CTL_KERN,KERN_PROC,KERN_PROC_PID,pid} kinfo_proc (648 B)","p_flag & P_TRACED(0x800)","debugged bool","S"),
("DBG-3","debugger","0x3fab1c","-[SQX9IBYpya APDm_I8TxiOL]","gc_dbg_ioctl_tiocgwinsz","ioctl(1, TIOCGWINSZ 0x40087468)","== 0 (stdout is a terminal => LLDB/console attached)","part of debugged bool","S"),
("DBG-4","debugger","0x32ed24","-[SQX9IBYpya oCqRcvoX]","gc_dbg_isatty","isatty(1)","!= 0","part of debugged bool","S"),
("DBG-5","debugger","0x559e50","+[ZhAK3ER6 GBPGPRdW]","gc_is_debugged_ptraced","sysctl KERN_PROC_PID(getpid)","P_TRACED","crash/device info is_debug","S"),
("DBG-6","tamper","0x64d374","-[ZX8dhZcUg3 ZA4pMM3Kapr]","gc_exe_cryptid_from_file","main executable file: FAT (0xCAFEBABE) / MH_MAGIC_64, LC_ENCRYPTION_INFO(_64)","cryptid==0 => decrypted/resigned","App encrypted status","S"),
("DBG-7","tamper","0x2d0368","sub_2D0368","gc_image0_encryption_info","_dyld_get_image_header(0) load commands 0x21/0x2C","cryptid != 0","{isEncrypted,cryptid,cryptoff,cryptsize,architecture,command}","S"),
("SIM-1","emulator","0x443014","+[ZhAK3ER6 yXJ6YA_gTV]","gc_is_simulator_arch","machine arch (PHrJ3Q4PmqA)","== 'x86_64' || 'i386'","is_simulator","S"),
("SIM-2","emulator","0x48eeb4","-[pV1mtbAuc7c CIbnKK9XUUy_]","gc_receipt_env","appStoreReceiptURL path","contains CoreSimulator|XCTestDevices -> Simulator; hasSuffix /sandboxReceipt -> Sandbox; else AppStore","appstore_receipt_type / deployment_type","S"),
("SIM-3","emulator","0x3f902c","+[ZhAK3ER6 h0zm9jmz]","gc_is_from_appstore","embedded.mobileprovision, <bundle>/SC_Info","not simulator, not Sandbox, no provisioning profile, SC_Info exists","is_from_appstore","S"),
("SIM-4","emulator","0x699e8","+[ZhAK3ER6 RciZBoFQPk]","gc_platform_ios_on_mac","NSProcessInfo isiOSAppOnMac","-","apple_platform ios / ios_on_mac","S"),
("SIM-5","emulator","0x55ff48","+[GCCrashMonitor C0CPsSzs]","gc_crash_device_info","UIDevice, sysctl, bundle","-","is_debug, is_simulator, is_app_extension, is_from_appstore, appstore_receipt_type, apple_platform, deployment_type, device_simulator_model","S"),
# --- Jailbreak engine k5gV41tvv2D (GCJailbreakDetectionOperation-like) ; method codes = RaGonvzu.Q2WNKhachw
("JB-0","jailbreak","0x5e64ec","-[k5gV41tvv2D tj_DLjBQ]","gc_jb_run_all_checks","-","twR8vJUDSge (config present) -> config-driven set, else built-in set; then Cdh11wq9 aggregates; elapsed time stored","list of RaGonvzu{result,detected_method,fail_path} -> ImglfTduU packs {detected_method, fail_path(_dict), additionals}, encrypted -> jailbreak/rooted","S"),
("JB-1","jailbreak","0x7ba88","-[k5gV41tvv2D QxT5N0asEP]","gc_jb_m0_access_paths","path list (encrypted built-in q8ThHSXi_ + config pRu51X2MUJ2C - whitelist We3IPnXq9B)","access(path, F_OK)==0","method 0, fail_path joined ','","S"),
("JB-1c","jailbreak","0x10cb64","-[k5gV41tvv2D p3fzDk2rDV]","gc_jb_m0_cfg_paths","config path list (ios_path_list_for_jailbreak_detection)","exists","method 0 / config_not_found","S"),
("JB-2","jailbreak","0x11ff9c","-[k5gV41tvv2D AepU24_UOq]","gc_jb_m1_app_bundles","NSFileManager enumerate '*.app' (file://localhost)","known JB app bundle present","method 1","S"),
("JB-2c","jailbreak","0x6f16a0","-[k5gV41tvv2D GIUSYm1O]","gc_jb_m1_cfg_fm_exists","NSFileManager fileExistsAtPath (config list)","exists","method 1","S"),
("JB-3","jailbreak","0x129dec","-[k5gV41tvv2D btPGUvZNaXM1]","gc_jb_m2_symlink_cfg","attributesOfItemAtPath / symlink check (config list)","path is symbolic link (e.g. /Applications,/Library/Ringtones moved)","method 2 check_symbolic","S"),
("JB-3b","jailbreak","0x6544a0","-[k5gV41tvv2D mrAHM0KEZTw]","gc_jb_m2_symlink","built-in list","symlink","method 2","S"),
("JB-4","jailbreak","0x365934","-[k5gV41tvv2D eQZvaRv3]","gc_jb_m3_write_cfg","open(path, O_CREAT|O_WRONLY) outside sandbox; OZ7x7iAO names /tmp.file,/GC.text,/root/GC.text,/private/GC.text,/jb/GC.text","open succeeds => sandbox broken","method 3 check_write {path,error_code}","S"),
("JB-4b","jailbreak","0x95650","-[k5gV41tvv2D IO6QbaSwpbq]","gc_jb_m3_write","same, built-in","open succeeds","method 3","S"),
("JB-5","jailbreak","0x2ced20","-[k5gV41tvv2D BhndbaSpQRB]","gc_jb_m5_spawn_cfg","spawn of binary list via Mdfpyz2O (posix_spawn-like); 'ipconfig' gets arg 'ifcount'","spawn succeeds (sandbox forbids)","method 5 check_spawn","S"),
("JB-5b","jailbreak","0x3320ac","-[k5gV41tvv2D JFvO12xu]","gc_jb_m5_spawn","built-in list","spawn succeeds","method 5","S"),
("JB-6","jailbreak","0x5843dc","-[k5gV41tvv2D CjLvZRldGnk]","gc_jb_m6_dyld_libs_cfg","_dyld_image_count/_dyld_get_image_name vs config lib list (u6HvIqWL + UipoqUG03wfc); also _dyld_register_func_for_add_image(sub_5803B8 dladdr)","image path contains listed lib (CKjJQMG_ArP)","method 6 check_lib + iKOrTElh NAfCr9ZqZoG3 stores /private/preboot/ hits as gc_rtp_detected_paths","S"),
("JB-6b","jailbreak","0x575e70","-[k5gV41tvv2D QWiqCR3o]","gc_jb_m6_dyld_libs","built-in lib list","match","method 6","S"),
("JB-7","jailbreak","0x19b0b8","-[k5gV41tvv2D EFiUKqNIyy]","gc_jb_m7_url_schemes_cfg","canOpenURL (+[k5gV41tvv2D canOpenURL:] 0x448ea0) on scheme list","scheme openable; Info.plist must whitelist cydia, activator, filza, zbra, sileo, undecimus","method 7 check_scheme","S"),
("JB-7b","jailbreak","0x3f6eb4","-[k5gV41tvv2D nJMNSGUjdK]","gc_jb_m7_url_schemes","built-in schemes","openable","method 7","S"),
("JB-8","jailbreak","0x192518","-[k5gV41tvv2D Pu871VuVN]","gc_jb_fs_api_selftest","NSFileManager APIs on own Documents dir resolved from hex selector names (enumeratorAtURL..., writeToFile:atomically:, fileExistsAtPath:, isWritableFileAtPath:, contentsOfDirectoryAtPath:error:, subpathsOfDirectoryAtPath:error:, canOpenURL:(app-settings)); writes Documents/cydia","results deviating from expected sandbox behaviour => API hooking (Liberty/Shadow-style bypass)","list {name,ret,err}","S"),
("JB-9","jailbreak","0x34b844","-[ql49JSh_0F1 pP9E8wL7]","gc_jb_dlib_paths","config ios_get_dlib_info paths: dlopen(RTLD_LAZY), NSBundle.allFrameworks bundlePath, NSData contentsOfFile","loadable/present","{lib_path:{name}} or {jailbreak:{lp:level}}","S"),
("JB-10","jailbreak","0x5f3e08","-[ql49JSh_0F1 oVNef563ep]","gc_jb_lib_versions","config ios_get_version_for_libs","-","{lib_ver:{name}} / {jailbreak:{lv}}","S"),
("JB-11","jailbreak","0x66a0ec","-[ql49JSh_0F1 RUSyg0rrtD]","gc_jb_bundle_ids","NSBundle bundleWithIdentifier (config ios_get_bundle_for_ids)","bundle present","{lib_ids:{name}} / {jailbreak:{li}}","S"),
("JB-12","jailbreak","0x18e65c","-[ql49JSh_0F1 yWEuXNiWhy]","gc_jb_substitute_inserter","dladdr of a libc/objc symbol; '/usr/lib/substitute-inserter.dylib'","dli_fname/dli_sname mismatch => substitute","{fname,dli_sname}","S"),
("JB-13","jailbreak","0x66bd50","-[rKHkPtxz7KAF KB7DIRyATQuX]","gc_installed_tweaks","/Library/MobileSubstrate/DynamicLibraries/*.plist Filter{Bundles,Executables}","tweak filter targets this app/bundle id","installed_tweaks; appHooked","S"),
("JB-14","jailbreak","0x5fb024","-[rKHkPtxz7KAF ba5QKMwzeU]","gc_installed_apps","/var/mobile/Containers/Data/Application/*/.com.apple.mobile_container_manager.metadata.plist MCMMetadataIdentifier","readable (sandbox escape)","installed_apps","S"),
("JB-15","jailbreak","0x169fdc","-[rKHkPtxz7KAF start]","gc_env_op_start","JB-13, JB-14, cellular (CTTelephonyNetworkInfo), interface_addresses, network change monitor","-","tweaks, apps, appHooked, cellularInfo","S"),
("JB-16","jailbreak","0x479664","+[iKOrTElh nNe9H4RWDzRt]","gc_latest_jb_status","NSUserDefaults gc_latest_jailbreak_status","-","cached status (+[i5TgNxcJ1c6w fJqNuucWMG] puts 'jailbreak' into crash/solution header)","S"),
("JB-17","jailbreak","0x6d37f4","-[P5KOCRBEffQH VzCPyEJqB]","gc_integration_check_schemes","Info.plist LSApplicationQueriesSchemes","must contain cydia, activator, filza, zbra, sileo, undecimus","integration error (anti-spoofing feature prerequisite)","S"),
# --- hooking / dyld
("HK-1","hooking","0x130e24","-[D8vpKXa3 EPhFs8nOJyOV]","gc_image_map_hook_scan","all dyld images (header, slide, name) sorted; sub_2AF274 dlsym/dladdr of critical funcs; sub_75030 ObjC IMP owner (class_getImageName)","function / IMP resolves outside its expected image (table sub_58770C: SYS_C,SYS_K,SYS_P,DYLD,OBJC,RPAC,MTC,CF,CFN,FD,CL,CM,SC,UI,Others; funcs dl.sy,dl.ad,dl.pl,sy.scn,sy.sc,sy.un,getenv)","{name,min,max,size,mt} per image + chase (pointer chain) / fwpt -> hooked_id / app_hooked","S"),
("HK-2","hooking","0x58770c","sub_58770C","gc_hook_scan_tables","-","builds lib->code and func->code dictionaries (obfuscated string concat)","codes used by HK-1","S"),
("HK-3","hooking","0x2c5004","-[N0WCdI7M K_8dem_qKoj]","gc_dyld_image_names","_dyld_get_image_name for all images","-","comma list -> dyld_image_list (config ios_enable_collect_dyld_image_list_field)","S"),
("HK-4","hooking","0x65c2ec","-[QrOrh7Npq VwKocisJv0LK]","gc_re_dylib_names","loaded images vs config list","image name contains listed lib (frida-gadget, cynject, libcycript ...) [G list]","GCReverseEngineeringDetectionOperation detected libs","S"),
("HK-5","hooking","0x5f1050","-[QrOrh7Npq DNgblkrtXnnc]","gc_re_open_ports","TCP connect to 127.0.0.1 (off_837A78 octets) for config port range '[a,b]'; optional ObtFanF4D5 probe (0.1s)","connect()==0 => port open (frida 27042 etc.)","detected ports list","S"),
("HK-6","hooking","0x47d3d4","-[QrOrh7Npq start]","GCReverseEngineeringDetectionOperation_start","HK-4 + HK-5","count>0 -> delegate NeSRpKA7eVEu","IiD1crx_k{libs,ports}","S"),
("HK-7","hooking","0x484c6c","-[iKOrTElh c4GT3biqP]","gc_hooking_info_get","keychain/defaults kGCHookingDataInfo (encrypted)","-","persisted hooking data (K8Q5Y_YqPpNp clear, zNFNDq4frzH set)","S"),
("HK-8","tamper","0x1a1dec","-[KJ4HERlo vaapBRa4Za5_]","gc_secure_enclave_probe","SecKey SE key gen 'com.gc.se.check.v1.E3A1F4C2-…', sign/verify, encrypt/decrypt, delete","verify fails / errors => tamper","{avaiErr,probeErr,keyGenErr,pubKey,sigLen,signErr,tamper,encErr,decErr,verified,keyDelErr} -> 'tamper'","S"),
("HK-9","tamper","0x11b058","sub_11B058","gc_codesign_bundle_check","stat(executable), _CodeSignature/CodeResources existence & size, exec mode/mtime","missing/abnormal => resigned/modified","{codeSignatureExists,codeResourcesExists,codeResourcesSize,executableSize,executableMode,executableModificationDate,isValid}","S"),
("HK-10","tamper","0x520b94","+[xLd2HhMPC z1MH5mNw]","gc_native_rasp_core","indirect API table (off_8B52A0/off_8B5328, 354 BLR), fopen, raw SVC 0x80 (12 sites: 2x sysctl, 2x __mac_syscall, 8 dynamic), GCAppAttestChallengeInfo","not decompilable (50K asm lines); [E] map: sysctl namelen 2, __mac_syscall(buf@0x8C4B80, 2)","App-Attest / native integrity state in qword_8C56E0","S/E/G"),
("HK-11","tamper","0x382378","sub_382378","gc_mock_crypto_guard","-","'Failed to encrypt due to mocking!'","refuses encryption if crypto mocked","S/G"),
("HK-12","tamper","0x66e100","sub_66E100","gc_mach_exc_crash_report","thread_get_state, vm_read stack walk","Mach exception handler (crash reporting, not anti-debug)","crash log","S"),
# --- sysctl device fingerprint
("SYS-1","device","0x2f0568","+[gtrLuv4udr ATJCCap19R]","gc_sysctl_full_fp","sysctlbyname hw.* cpu.* cache, kern.ostype/osrelease/osrevision/osversion/version/uuid/hostname/domainname/maxproc/maxfiles/nx/secure_kernel/bootargs/bootfile/aslr_generation_ltm/coredump/argmax/securelevel/hostid","-","short-key dict (hw.tt, kn.ba, kn.sk, kn.sl, kn.uid ...) -> DeviceInfo; kern.bootargs/secure_kernel/securelevel are tamper signals","S"),
("SYS-2","device","0x2ef148","+[gtrLuv4udr eEnp9J3m]","gc_sysctl_short_fp","subset (hw.prd,hw.tgt,kn.ver,kn.or,kn.ob,kn.host,kn.ba,kn.sk,kn.cd,net.*)","-","short dict","S"),
("SYS-3","device","0x370078","+[gtrLuv4udr rhWCMD6b]","gc_mem_stats","host_statistics64 + sysctlbyname","-","mem.act/free/used/cmp/wir/inact","S"),
("SYS-4","device","0x374068","+[gtrLuv4udr oD5OumnBahh]","gc_swap_stats","vm.swapusage","-","sw.tot/used/free","S"),
("SYS-5","device","0x42c1e8","+[gtrLuv4udr G8YKhIygWd]","gc_cpu_arch_name","hw.cputype","-","ARM64/ARM/x86_64/x86","S"),
("SYS-6","device","0x17e7f4","+[gtrLuv4udr YkWrudSQZe]","gc_sysctl_u64","sysctlbyname(name) u64","-","string","S"),
("SYS-7","device","0x2daed4","+[gtrLuv4udr HODI53Gk]","gc_sysctl_str","sysctlbyname string","-","string","S"),
("SYS-8","device","0x2eca94","+[gtrLuv4udr vM32Z6w7dbO]","gc_sysctl_u32","sysctlbyname int","-","string","S"),
("SYS-9","device","0x48f298","+[gtrLuv4udr o15R6typiW]","gc_sysctl_timeval","sysctlbyname struct","-","string","S"),
("SYS-10","device","0x6dd940","+[gtrLuv4udr rF6dAhCagj]","gc_sysctl_generic","sysctlbyname size probe + value","-","string","S"),
("SYS-11","device","0x11a0c4","-[N0WCdI7M alz5wUDbY8HU]","gc_hw_model","sysctl {CTL_HW, HW_MODEL}","-","model","S"),
("SYS-12","device","0x49e438","-[N0WCdI7M Z2oQ9mFNHPS_]","gc_uname","uname()","-","{sysname,nodename,version,machine,kernel}","S"),
("SYS-13","device","0x57e3ac","-[ACfuKbHqkksK HplvsEgN9x]","gc_running_processes","sysctl KERN_PROC_ALL kinfo_proc p_comm","-","running_processes (GCRunningProcessOperation)","S"),
# --- risk signals
("RS-1","risk","0x0","-[blmjnC9sLKx dwr4xcrVX] / -[K0dnfizZBos dwr4xcrVX]","gc_rs_location_data","LOC-1 dicts","-","RiskSentry LocationData{lat,lon,acc,verticalAcc,alt,ellipsoidalAltitude,speed,speedAccuracy,course,courseAccuracy,isProducedByAccessory,isSimulatedBySoftware,isPreciseLocation,timestamp}","S"),
("RS-2","risk","0x0","-[pOXK2vBgyhJ dwr4xcrVX]","gc_rs_connected_wifi","NET-8","-","ConnectedWifiData","S"),
("RS-3","risk","0x0","-[j6ow00dhgu dwr4xcrVX]","gc_rs_latency","ping/stun/websocket collectors (ios_rs_ping_servers, ios_rs_stun_hosts_latency)","-","LatencyData, PingMetrics{rttMin/Avg/Max/Mdev,packetLoss,ttl}, StunMetrics, WebSocketMetrics, DeviceConnectionType","S"),
("RS-4","risk","0x0","-[yu7PO9aT dwr4xcrVX]","gc_rs_filesystem","file entries","-","FileSystemInfo{FileEntry}","S"),
("RS-5","risk","0x0","-[myyfZyZNqt dwr4xcrVX]","gc_rs_ntp","NTP hosts","-","NtpData (clock tamper)","S"),
("RS-6","risk","0x0","RiskSentryInnerRequest_VpnData / LocationIntegrityScan / NetworkInfo / WifiApsData","-","-","descriptors present but NO builder references the classes in this build","unused in 2.10.0 payload","S"),
]
FIELDS = ["id","area","ea","function","proposed_name","reads","condition","reports","conf"]
if __name__ == "__main__":
    with open(os.path.join(OUT, "detections.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(FIELDS); w.writerows(R)
    with open(os.path.join(HERE, "table.md"), "w") as f:
        f.write("| id | ea | function | reads | condition | reports | conf |\n|---|---|---|---|---|---|---|\n")
        for r in R:
            esc = lambda s: s.replace("|", "\\|")
            f.write("| %s | `%s` | `%s` | %s | %s | %s | %s |\n" % (r[0], r[2], esc(r[3]), esc(r[5]), esc(r[6]), esc(r[7]), r[8]))
    print(len(R))
