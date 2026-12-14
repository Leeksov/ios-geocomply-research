"""IDAPython: annotate the GeoComplySDK native anti-tamper / RASP core.
Comments + renames derived in re/geo/rasp.md. Read-only intent: run only on a private
DB copy, NOT the real GeoComplySDK(_deflat2).i64. (idaq never saves.)

    import idc, ida_name
    exec(open('re/geo/rasp_apply.py').read())
"""
import idc, ida_name

SN = ida_name.SN_NOWARN | getattr(ida_name, "SN_FORCE", 0)

def nm(ea, name):
    idc.set_name(ea, name, SN)

def cfn(ea, cmt):
    idc.set_func_cmt(ea, cmt, 1)

def c(ea, cmt):
    idc.set_cmt(ea, cmt, 1)

# ---- function roles (descriptive; not vendor names) ----
nm(0x520b94, "IXGuardRASP_z1MH5mNw_body")       # +[xLd2HhMPC z1MH5mNw]
nm(0x4ff274, "IXGuardRASP_UVA2sgG3ptn_trigger")  # +[xLd2HhMPC UVA2sgG3ptn]
nm(0x503080, "IXGuardRASP_bodyC")                # sub_503080
nm(0x740f6c, "IXGuardRASP_swift_body")           # sub_740F6C
nm(0x739764, "IXGuardRASP_initfunc_integrity")   # InitFunc_0
nm(0x74ac10, "IXGuardRASP_read_SystemVersion_plist")  # sub_74AC10
nm(0x3766ac, "IXGuardRASP_api_index_dispatch")   # sub_3766AC (off_8AA888)

cfn(0x520b94, "iXGuard ObjC RASP main body. Private dlsym API table @0x8b3550 (34). "
              "Checks: Mach exception-port/debugger, injected dylibs, swizzle, AMFI dev-mode, "
              "Mac(/opt/homebrew/bin/brew), sandbox/MAC, unlink/unmount JB probes, App Attest. "
              "13 raw svc, 16 brk#1 fail-closed traps. Results -> geo packet rtp_list*/rtp, app_attest.")
cfn(0x4ff274, "iXGuard RASP dispatch-once trigger injected into getters; spin-locks dword_8CE598/"
              "dword_8CF4D8, runs the core once/process, returns real property.")
cfn(0x503080, "iXGuard ObjC RASP helper body C; shares dlsym table @0x8b3550; 1 __mac_syscall, 2 brk.")
cfn(0x740f6c, "iXGuard Swift RASP body; CryptoKit AES-GCM table @0x8cd290; 1 __mac_syscall, 1 brk.")
cfn(0x739764, "iXGuard load-time integrity compare (mod_init). Indexes the mach-header arg (MBA keys "
              "from qword_8CD8F0, stride 0x298/8), deref +0x26169190, cmp vs 0xFA6B660924041686-key -> W20.")

# ---- data tables ----
nm(0x8b3550, "ixg_rasp_objc_dlsym_names")   # 34 inline-decrypted API name strings
nm(0x8cd290, "ixg_rasp_swift_dlsym_names")  # 37 CryptoKit/Swift/objc API names
nm(0x8b52a0, "ixg_rasp_api_ptr_table")      # resolved fn-ptr table (shared w/ crypto encryptors)
nm(0x8b5328, "ixg_rasp_z1_selfimp_slot")    # -> loc_549748 (z1 re-dispatch)
nm(0x8c56e0, "ixg_rasp_z1_svckey_state")    # key-global (svc numbers) + internal state, z1-private
nm(0x8c4b80, "ixg_rasp_mac_policy_buf_z1")  # __mac_syscall policy name (runtime-decrypted)
nm(0x8b5740, "ixg_rasp_mac_policy_buf_c")   # __mac_syscall policy name, body C
nm(0x8ccb28, "ixg_rasp_mac_policy_buf_swift")
nm(0x8ccb80, "ixg_rasp_swift_svckey")
nm(0x8bd420, "ixg_rasp_bodyC_svckey")

# ---- svc sites (number, meaning) ----
SVC = {
    0x524918: "svc unlink(10) path=[X19+0x3e08]  fs write/delete JB probe",
    0x527e7c: "svc unlink(10) path=[X19+0x3598]  fs write/delete JB probe",
    0x52b17c: "svc unlink(10) path=[X19+0x39d0]  fs write/delete JB probe",
    0x5311a4: "svc unlink(10) path=[X19+0x4240]  fs write/delete JB probe",
    0x53d8d0: "svc unlink(10) path=[X19+0x2d28]  fs write/delete JB probe",
    0x540f58: "svc unlink(10) path=[X19+0x3160]  fs write/delete JB probe",
    0x54687c: "svc unlink(10) path=[X19+0x3160]  fs write/delete JB probe",
    0x550e68: "svc unlink(10) path=[X19+0x3e08]  fs write/delete JB probe",
    0x524f44: "svc unmount(159) path=xmmword_8C09F8  unmount JB test",
    0x52f3e4: "svc __mac_syscall(381) policy=qword_8C4B80 call=2  MAC/sandbox policy query",
    0x54832c: "svc __mac_syscall(381) policy=qword_8C4B80 call=2  MAC/sandbox policy query",
    0x55010c: "svc sysctl(202) {0,3}=name2oid 'security.mac.amfi.developer_mode_status'",
    0x550290: "svc sysctl(202) {0,3}=name2oid 'security.mac.amfi.launch_env_logging'",
    0x505384: "svc __mac_syscall(381) policy=qword_8B5740 call=2  MAC/sandbox policy query (body C)",
    0x745634: "svc __mac_syscall(381) policy=qword_8CCB28 call=2  MAC/sandbox policy query (Swift)",
}
for ea, t in SVC.items():
    c(ea, t)

# ---- brk #1 fail-closed traps ----
BRK = [0x522bb4, 0x5273f8, 0x52ab5c, 0x52e508, 0x52fb50, 0x531e44, 0x534ccc, 0x53bb24,
       0x53d588, 0x547a6c, 0x548ccc, 0x548ce8, 0x549f88, 0x54e514, 0x54f2a8, 0x54f5c8,
       0x503fd0, 0x50759c, 0x7447c4]
for ea in BRK:
    c(ea, "iXGuard brk#1 fail-closed trap (anti-patch landmine; reached only if a guard is flipped)")

print("rasp_apply: %d svc + %d brk annotated" % (len(SVC), len(BRK)))
