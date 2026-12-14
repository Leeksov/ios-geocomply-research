# mvgdeob patch proposal: residual `br`/`svc` gaps (found on GeoComplySDK)

Patch: `mvgdeob_geo.patch` (unified diff against `~/Desktop/mvg/mvgdeob`, `patch -p1` from `~/Desktop/mvg`;
touches `emu.py`, `resolve.py`, `stackcff.py`, `__main__.py`, +232/−9 lines). **mvgdeob itself was not edited.**
Everything is additive: each new path runs only where the old code gave `dynamic` / no jump table.

## 1. The all-ones seed faults on 0xff.. pointers (bug, emu.py) — biggest win
Seed 1 fills the stack and unmapped pages with `0xff` and sets the registers to `0x7FFFFFFFFFFF`. A slice that
loads a pointer from the stack and dereferences it (`ldr x8,[sp,#k] ; ldr x8,[x8]`) reads at `0xffff…ffff`.
That 8-byte access straddles 2^64, so `_on_unmapped` can't map it. The same happens with `x19 = 0x7FFF_FFFF_FFFF` +
`#0x838`, which leaves the 47-bit VA. The run faults, `eval_reg` gets `None` for that seed, and the site is dropped as
`dynamic`, even when the instruction that faults is unrelated to the branch target. Example: 0x8c5ac `adrl x8,cell ; ldr x8,[x8,#0x1e8] ; br x8`.
**Fix:** when the seed-1 run fails, re-run it once with every register, stack word, page fill and call clobber set to
`ALT_ONES = 0x7FFFFF000000`, a canonical value with 16 MiB headroom. The agreement and flag-flip checks don't change.

## 2. Jump-table base outside the slice (resolve.py `_resolve_jtbl` + `_pred_const`)
The dispatcher block (`ldr wS,[x29,#-k] ; cmp ; b.hi ; adr ; ldrh w,[x24,x8,lsl#1] ; add ; br`) is a join, so the
unique-predecessor slice starts there, and the table base (`x24`, `x13`…) is set before the loop. The fix adds a
second attempt that finds the registers the slice reads before writing them, then takes each register's value from
the predecessors. Predecessor slices that never write the register are transparent. The defining slices must all
agree, and at least one is required. The jump table is then emulated with those values as `init`.

## 3. csel ladders: multi-way dispatch without a jump table (resolve.py `_ladder`, `_resolve_ladder`, `ladder_patches`)
```
cmp wS,#k0 ; csel x9,x10,x9,eq   (x10 = cell_k0)   ... repeated ...
cmp wS,#kn ; csel x8,x10,x9,eq ; ldr x8,[x8] ; br x8
```
`_resolve_csel` only handles a single 2-way csel. The new code parses the groups, forces `wS = k` at the start of the
region for each case (and `kmax+1` for the default), and emulates the slice. It then rewrites the region in place as
`cmp wS,#k ; b.eq T_k … ; b T_default`, or `ldr xR,[xAcc] ; br xR` when the default isn't constant, padded with `nop`.
The rewrite is only applied if every scratch register the region wrote is dead at all targets (`StackCFF.live_in`).
Only the group's own cell-address `adrp/add` are absorbed into the region, and an unparsed csel just before the region
disables the constant default. On geo, 10/10 ladders resolve and are rewritten. I checked the rewritten bytes against
the resolver's targets. I did not run a dynamic equivalence test.

## 4. svc in a join block (resolve.py `_svc_per_pred`)
`mov x16,x23 ; b L` / `L-4: mov x16,#1 ; L: svc`: the code now resolves x16 for each predecessor and adds the record kind
`svc_multi`. On geo, 0x524f44 resolves to `unmount` (159) on one edge and `exit` (1) on the other.

## Results, round 1, unchanged settings
| | geo before | geo after | mvg_tft before (out/v10 r1) | mvg_tft after |
|---|---|---|---|---|
| br dynamic | 213 | **130** | 2902 | **913** |
| br direct / jtbl / ladder | 3223 / 78 / 0 | 3279 / 95 / 10 | 8195 / 1569 / 0 | 8792 / 2817 / 1 |
| svc resolved | 13/43 | 14/43 (+1 `svc_multi`) | 810/1555 | 886/1555 |
| CFF dispatchers | 58 | **75** | 1392 | **2373** |
| CFF edges patched (const+cond) | 8273 | 8949 | 67969 | 81316 |
| patch words | 19764 | 20715 | 196993 | 228283 |

**Before merging:** the larger mvg_tft gain (jump tables that were previously unreachable now unflatten) has to go
through the normal QA: `ida_check.py` → `ida_absorb.py` → `ida_repair.py` on a copy of each IDB. I did not run
Hex-Rays on the new output. Two stack-CFF workers crashed in Unicorn in one geo run; `forkmap` isolates these.
`ida_apply.py` ignores the new kinds `ladder` / `svc_multi`, which is harmless because their patches go through the
generic `patches` list. Comments for them would be a small follow-up.

## What is still unresolved on geo (130 br / 28 svc), and why it stays that way
* 105 `br`: ObjC block and C tail calls `ldr xN,[xObj,#0x10] ; …epilogue… ; br xN`. These are real indirect calls.
* 14 Swift-runtime / ObjC-IMP tail calls: Swift async `and x29,#0xefff…; br x0`, value-witness `ldur x8,[x0,#-8]; ldr x2,[x8,#8]`,
  and `+[IkQvF3oLK …]` / `-[KJ4HERlo r9QBsnCj]` tail-calling an IMP they looked up. All real.
* 2 GPB descriptor callbacks: real.
* 3 + 4 compiler switches whose bound check is outside the slice (`ldrb` tables in 0x271a10, 0x51b518, 0x66f268,
  0x464f04, plus `-[GPBMessage serializedSize]`, sub_76018, `-[GCPackageSubmissionOperation start]`). IDA already
  shows these as switches, so they are harmless.
* 2 cell loads inside the merged "base"-mode bodies (0x2277a8, 0x3955ac): the dispatcher state is written through `[x19,#k]`.
  This is real obfuscation that is left over. Base-mode CFF stays only partly unflattened (491/1720, 555/1929, 327/1061, 513/1629 edges).
* 28 `svc`: `mov x16,xN ; svc 0x80 ; cset ; ccmp ; csinv` `syscall()`-style gateway stubs placed after method
  epilogues. Nothing references them: no static, data, resolved br/blr or emulated-blr xrefs. They are dead and left as they are.
