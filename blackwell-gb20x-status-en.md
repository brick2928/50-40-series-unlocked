# Blackwell (GB20x / RTX 50 series) — Why It Still Can't Be Unlocked: Mechanism, State of Exploration, and the Readable Register Surface

> Project origin: [issue #168](https://github.com/physicsdolphin/nv-uefi-unlocker/issues/168)
> (GB206 read-only sampling, 2026-11-04) + [steviecurrie/gpu-unlock-gb206](https://github.com/steviecurrie/gpu-unlock-gb206)
> (GPL-2.0, probe and two capture runs submitted with the issue).
>
> This document records **read-only** findings only. On the 50 series the transactional path is still skipped (outside the segment handled by `asset_family()` in `loader/src/main.rs`); as of this round, ssdiag / diag-unlock now log the FEAT block instead of printing
> "FEAT addresses not mapped".
>
> First-hand/second-hand tiering: **measured** = read back by the community or this repo on real hardware; **public header/disassembly** = reproducible
> static evidence; **inference** = explicitly labeled. Conflict-resolution order follows §10 of the project brief.

## 0. Summary of findings

| Question | Current status |
|---|---|
| Does the clamp exist? | **Yes, and it's identical across the whole lineup.** GB206 / GB205 `FUSE_SS_FMLA32=3`, `IMLA1/2/4=3`, byte-identical to GB202 / GB203M; `FEAT_READOUT_1=0x00c36180` is **byte-identical across all four cards**, even though GB206/GB205 have far fewer SMs than the 5090 |
| What is the gate? | `FEAT_OVR_PLM=0xfffffb8f`: read mask `0xf`, write mask `0x8` (**PL3 only**). Host writes (PL0/PL2) to SS0/SS1/PLM are all silently dropped (0/3 accepted, readback unchanged) |
| Is the override path itself disabled? | **No.** `FUSE_FEAT_OVR_DIS=0`, `FUSE_EN_SW_OVERRIDE=0`, same values as GB202/GB203M/GB205/A100/170HX. The only wall is privilege level |
| Is this a silicon issue? | **No.** The RTX PRO 6000, on the same GB202 die, runs at full speed (BF16→FP32 518 TF/s), `FEAT_READOUT_1=0` — pure product segmentation |
| Why don't the old methods work? | Blackwell's boot chain **has no SEC2 stage**: FSP(ROM, PL3) → GSP BootROM(ROM, PL3) → FMC(host-supplied, signed+encrypted, PL3) → GSP-RM(plaintext, PL2). The Ada/Ampere vehicle of "signed booter stack overflow → ROP gadget → write to PLM" doesn't exist |
| Is there a GB20x booter? | **Not publicly.** `kgspGetBinArchiveBooterLoadUcode` only branches explicitly for TU102/TU116/GA100/GA102/AD102; everything else falls to a shared fallback. In the open modules that fallback is a NULL stub — the real image exists only in the closed-source `nv-kernel.o` |
| Could a debug image serve as a backdoor? | **No.** For the GB202 array (reused via HAL for GB206 etc.), the debug/prod FMC `UCODE_IMAGE`/`UCODE_HASH` are byte-identical (even the ciphertext is identical); only `UCODE_PKEY` (104 B) and `UCODE_SIG` (96 B) differ (200 B total; 191 B actually change), and there's **no multi-signature slot table** to allow downgrading |
| What about decrypting the FMC? | Failed, and one route has already been exhausted: an MD5-IV permutation family, full `16!` search × two containers × five modes, zero hits; switching to a real RISC-V-code scorer still yielded no key |
| What else is still open? | ① the suspend/resume trust surface (SR state 205.875 MiB/card, entropy 7.9998); ② the FSP/FMC parser (host input checked across alignment/exact-value/bounds/authentication, with 11 heap-size levers); ③ the per-SM selector (only the global FEAT block has been probed so far; cross-card read-only collection of GB206 TPC floorsweeping is underway — [D#216](https://github.com/physicsdolphin/nv-uefi-unlocker/discussions/216): the 5060 Laptop `2d59` measured at 13 TPC/26 SM, soliciting the same six-value sample protocol for the desktop 5060 Ti `2d04`, with the Linux read-only collector and contribution guide in its linked repo); the mobile GB206 `2d58` has been supplemented by [#283](https://github.com/physicsdolphin/nv-uefi-unlocker/issues/283) (36 SM/18 TPC, L2 32 MiB closing OQ #19, zero writes/read-only under SB+HVCI), with HMMA normalization of 0.51× consistent with §1.2 |
| What can this project do? | Read-only: efi SAMPLE, ssdiag, diag-unlock all now cover this block (this round). Transactional: can't run yet, waiting on a PL3 execution primitive |

## 1. The clamp and the gate: same shape as Ada, but what's read out isn't Ada semantics

GB206 measured (`10de:2d04`, RTX 5060 Ti 16 GB, driver 615.71.10, Linux 6.12.113,
BAR0 `0xf8000000`, bound to the `nvidia` driver, byte-wise `ioread32`); GB205 measured (`10de:2f18`,
RTX 5070 Ti Laptop 12 GB, 46 SM / 23 TPC, driver 621.01, VBIOS `98.05.31.00.44`,
read-only sample, see [GB205 measurement archive](evidence/gb205-2f18/README.md)):

| Register | Offset | GB206 | GB205 (5070 Ti Laptop) | GB202 (5090) | GB203M |
|---|---|---:|---:|---:|---:|
| `PMC_BOOT_0` | `0x000000` | `0x1b6000a1` | `0x1b5000a1` | `0x21120000` | `0x1b3000a1` |
| `FUSE_SS_FMLA16` | `0x8207d4` | 0 | 0 | 0 | 0 |
| **`FUSE_SS_FMLA32`** | `0x8207d8` | **3** | **3** | **3** | **3** |
| `FUSE_SS_IMLA1` | `0x8207e0` | 3 | 3 | 3 | 3 |
| `FUSE_SS_IMLA2` | `0x8207e4` | 3 | 3 | 3 | 3 |
| `FUSE_SS_IMLA4` | `0x8207ec` | 3 | 3 | 3 | 3 |
| `FUSE_SS_DP` / `FFMA` / `IMLA0` / `IMLA3` | — | 0 | 0 | 0 | 0 |
| `FUSE_FEAT_OVR_DIS` | `0x8203f0` | 0 | 0 | 0 | 0 |
| `FUSE_EN_SW_OVERRIDE` | `0x820040` | 0 | 0 | 0 | 0 |
| `FUSE_SS_PLM` | `0x8200fc` | `0xfffffbff` | `0xfffffbff` | — | `0xfffffbff` |
| **`FEAT_OVR_PLM`** | `0x823804` | **`0xfffffb8f`** | **`0xfffffb8f`** | **`0xfffffb8f`** | **`0xfffffb8f`** |
| `FEAT_READOUT_1` | `0x823818` | **`0x00c36180`** | **`0x00c36180`** | **`0x00c36180`** | `0x00c36180` |
| `FEAT_READOUT_0` | `0x823814` | `0x00000233` | `0x00000233` | `0x00000233` | — |
| `FEAT_OVR_ECC` | `0x82380c` | `0x00888888` | `0x00888888` | `0x00888888` | — |
| `FEAT_OVR_ECC_1` | `0x823810` | `0xaa2a2aaa` | `0xaa2a2aaa` | `0x002a2aaa` | — |
| `SECURE_FEAT_OVR_QUADRO_WR_SEC` | `0x82038c` | 2 | 2 | 2 | — |
| `SM_ISSUE_RATE_MODIFIER` | `0x504204` | 5 | 5 | 5 | — |
| `SEC2_PLM` | `0x8403c4` | `0x00000b0f` | `0x00000b0f` | — | — |
| GFW falcon CPUCTL | `0x110100` | `0xbadf5720` | `0xbadf5720` | `0xbadf4100` | — |

Write ladder (`SS0=0x88888888`, `SS1=0x8`, `PLM=0xffffffff`, original value restored after each readback):
**0/3 accepted, readback unchanged, silently dropped**, same as GB202/GB203M.

### 1.1 `FEAT_READOUT_1`'s bit fields are non-contiguous

The "nine contiguous 3-bit fields" convention used by Ada/Ampere samplers (`(v >> (3*i)) & 7`)
is wrong. The fields sit at bit offsets `0, 3, 7, 10, 13, 16, 19, 22, 28` (bit 6 and bits 27:25 are gaps).
For the factory value `0x00c36180`, contiguous decoding prints `0 0 6 0 6 6 0 6 0` (four out-of-range 6's);
the correct decoding is `0 0 3 0 3 3 0 3 0` (field order `imla0 fmla16 fmla32 ffma imla1
imla2 imla3 imla4 DP`).

### 1.2 On Blackwell, "3" is not 1/8

The public `ctrl2080gr.h` enum defines selector `3` as `REDUCED_SPEED_1_8`, but
Blackwell's code→rate law differs:

- `fmla32 = 3` measures at roughly **half speed** (GB206: FP16→FP32acc 48.33 TF/s at the factory 180 W cap;
  vendor spec 47.4, unclamped path 86.27, ceiling ~1.79×; GB205 5070 Ti Laptop driver `621.01`,
  measured via the cross-platform steady-state script [blackwell_clamp_eval.py](../tools/bench/blackwell_clamp_eval.py),
  clock-normalized `FLOP/clk/SM`: FP16→FP32 `0.49×`, BF16→FP32 `0.48×`, TF32 `0.48×`,
  FP8→FP32 `0.50×`, while unclamped FP16→FP16 accumulate reaches `0.83×`, and paired A/B clock normalization gives `1.68–1.71×`,
  but sample-relative L2 error rises by about 16.6×; see [GB205 measurement archive](evidence/gb205-2f18/README.md)) — not 1/8;
- under `imla1/2/4 = 3`, INT8 is still full speed;
- `READOUT_1` is a **fuse mirror**, not an effective rate readout; on both sides, every RM
  consumer of `READOUT_0/2` is an ECC-capability bit — none reads a rate.

So any print routine must show both the raw word and the "field (not rate)" label — **do not**
decode a 3 as 1/8 using the Ada law.

### 1.3 Mobile GB206 (`2d58`) is the same shape as the desktop part

[#283](https://github.com/physicsdolphin/nv-uefi-unlocker/issues/283) gives a read-only re-check on a Framework Laptop 16 (RTX 5070 Laptop, `10de:2d58`, SUBSYS `000ef111`, VBIOS `98.06.3e.00.0a`, driver 596.49, 36 SM/18 TPC): `PMC_BOOT_0=0x1b6000a1`, `FEAT_OVR_PLM=0xfffffb8f`, `FEAT_READOUT_1=0x00c36180`, `FUSE_SS_FMLA32=3` / `IMLA1/2/4=3`, byte-identical to the desktop GB206; factory `FEAT_SS0=0x04675077` / `FEAT_SS1=0x00043000` (enable bits all clear). Clock-normalized HMMA measures `993.01` vs `510.63 FLOP/SM/cycle` (**0.514×**), consistent with §1.2's "selector 3 ≈ half speed." The `--prom-bit` full read-only pass added on 2026-11-23 (zero writes, no leftover state from the temporary driver) aligns this same FEAT/fuse/PLM block byte-for-byte with GB202, GB203M, GB205, and the desktop GB206, and closes the OQ #19 GB206 L2 prediction at **4 LTC × 4/4 slices × 2 MiB = 32 MiB** (driver reports `L2_CACHE_SIZE = 33,554,432 B`); this pass was completed with Secure Boot + HVCI + VulnerableDriverBlocklist all enabled. No EFI/transactional work.

### 1.4 2026-12-03 three-card batch: GB203M (5080M) and GB205 (5070)

[#237 comment](https://github.com/physicsdolphin/nv-uefi-unlocker/issues/237#issuecomment-7395924852)
brings two new 50-series read-only samples (the same batch also included a GA106M 3060M); raw dumps and the full read-out are in the
[evidence archive](evidence/issue237-0821-batch/README.md). Key values for the two cards:

| Register | GB203M (5080M, `2c59`) | GB205 (5070, `2f04`) |
|---|---|---|
| `PMC_BOOT_0` | `0x1b3000a1` | `0x1b5000a1` |
| `GR_TOPO` | `0x08040006` (6 live GPCs) | `0x06030005` (5 live GPCs) |
| `TPC_GPC` | `0xff, 0xc1×6, 0xff×5` | `0xe1, 0xe0×4, 0xff×7` |
| `LTCNT` / slices | 8 / LTC0–7 3/4 | 6 / LTC0–5 4/4 |
| `L2_FBP` eff | `0x12×4, 0xff×2` | `0x00×3, 0xff×3` |
| L2 total | 8×3×2 = **48 MiB** | 6×4×2 = **48 MiB** |
| `IFF_RECORD` | `0x0459043b` | same |
| `FEAT_OVR_PLM` | `0xfffffb8f` | same |
| `FEAT_READOUT_1` | `0x00c36180` | same |

- Both cards: `FUSE_SS_FMLA32=3`, `IMLA1/2/4=3`, all other SS fields 0; `FUSE_FEAT_OVR_DIS=0`,
  `FUSE_EN_SW_OVERRIDE=0`; `FUSECTRL_PLM=0xfffffb8f` (bit4=0); the app08 gate at `0x823b24/28`
  has bit6=1/0; the `GA100_SM_OVR_RGN` 32-word all-zero island is still present.
- **The IFF field in `0x0459043b`, decoded as 12-bit, is `0x43b..0x459` (1083..1113)**,
  which the 10-bit mask in 0.8.21 prints as `59..89`; the current source (ssdiag 0.8.31)'s
  `fuse_decode.rs::iff_range` now uses the 12-bit mask `0xfff` and includes a unit test
  for `0x0459_043b` (this entry keeps the reading as it was at the time of the batch).
- At `0x821200+4f` both cards read `0x1,0,0,0x3` while the effective values differ → on GB20x this word is no longer
  `OPT_ROP_L2_DISABLE_FBP` (the tool's `cand=!=pack` check has already flagged it).
- The 5070, under **Secure Boot ON + Secure Launch PROVISIONED**, reads out all of BAR0,
  again supporting the existing position that "loading can happen even with SB on."

## 2. The real break point: the boot chain is missing the SEC2 stage

Blackwell's reset→GSP-RM chain (as described both in this generation's public kernel docs and in nova-core):

```
FSP          (immutable ROM, PL3)
  → GSP BootROM (immutable ROM, PL3)
    → FMC       (host-supplied, signed, encrypted, PL3)
      → GSP-RM  (host-supplied, signed, plaintext, PL2)
        → host driver / CUDA
```

Compare with Ada/Ampere: that chain has a SEC2 stage, where the driver sends a **signed
booter** into the SEC2 mailbox; the booter's signature-DMA unbounded-copy overflows the DMEM stack →
reuses stock instructions as a ROP gadget → writes `FEAT_OVR_PLM` from within heavy-secure mode.
On Blackwell:

- **There is no GB20x SEC2 booter image.** The open modules contain only a 303 B Turing booter
  and a 6,233 B Ada secure-scrub; the shared fallback it dispatches to is a NULL stub.
  The nova-core documentation states outright that on Hopper/Blackwell there is "no SEC2 involvement, no Booter ucode, and
  no FWSEC-FRTS stage."
- **The SEC2 hardware is present but empty.** DMEM `0x8401c0/c4` is a genuine port (`AINCR` works), the first
  8 KiB are all zero; IMEM reads `0xbadf5720` for the host and `0xbadf5723` for the GSP; EMEM reads
  `0x02000040`/0; PLM `0x8403c4 = 0x00000b0f` (fully readable, write-locked).
- **The GFW Falcon CPUCTL is unreadable** (`0xbadf5720`), so this repo's transactional scaffolding of "wait for GFW, kick off
  FWSEC" has no target on the 50 series either.
- **The host driver's FMC boot path is a built-in deadlock**: `RmDisableCotCmd=0x10` selects
  `_kgspBootstrapGspFmc_GH100`, whose first step requires a GSP reset, and that reset requires the L0 read/write
  enable bits of `NV_PGSP_FALCON_RESET_PRIV_LEVEL_MASK` (`0x1103c4`); at cold boot those bits are clear, and only
  a running GSP firmware sets them. The host cannot reset the very GSP it needs reset to proceed.
  A failed attempt leaves behind an ioctl that never returns — a one-shot experiment.

Separately, the parser checks after the FMC are tight — the COT/`WprMeta`/signature segment/radix3 pointers are
checked for alignment, exact value, bounds, and authentication; every byte of the bootloader sits behind
authentication. The only "soft" spot is the heap size (it doesn't move the protected region, only shifts the
non-protected base from the WPR base, with 11 layout levers). That means even with an encrypted FMC in hand,
tampering with the boot inputs is not trivial either.

## 3. Four remaining paths in — current status of each

### 3.1 Find/extract a GB20x booter — publicly does not exist

The HAL for `kgspGetBinArchiveBooterLoadUcode` only has explicit variants for TU102/TU116/GA100/GA102/AD102;
everything else (including all of Blackwell) falls to the shared `_80f438` fallback; in the open modules that
fallback is a NULL stub (the real object is generated elsewhere), and the GB20x image exists only in the closed-source `nv-kernel.o`.
With no plaintext booter to disassemble, there's no object to mine a gadget from.

### 3.2 Substituting a debug-signed image — the image is byte-identical; only the PKEY + signature change

There was a reasonable hypothesis: a debug build might be extractable → runnable at PL3 → no booter needed.
Testing disproves this. In the `_GB202.c` bindata under `src/nvidia/generated/` of the open modules for
615.71.10 and 615.78.08 (identical across both versions):

| Asset | debug | prod |
|---|---|---|
| `UCODE_IMAGE` (287,304 B) | ciphertext entropy 8.00 | **byte-identical to debug** |
| `UCODE_HASH` (48 B) | `b54e23af…` | **byte-identical to debug**; equals the image's SHA-384 |
| `UCODE_PKEY` (104 B array, declared 97 B) | `04d30bd5…` | differs (`048bf118…`; 95/104 B changed) |
| `UCODE_SIG` (96 B) | `c9907005…` | differs (`207634c2…`; 96/96 B changed) |

The array is named `_GB202`; GB206 has no independent FMC array — the HAL in `g_kernel_gsp_nvoc.c`
dispatches GB202/GB203/GB205/GB206/GB207 all to `_GB202` (line 962/1001 in 615.78.08). So this is
the GB202 array being reused on GB206, not GB206-specific data.

"DebugSigned" only swaps the public key and signature (the PKEY 104 B + SIG 96 B = 200 B fields), the image and
hash are unchanged. And the FMC uses a **single 96 B signature** — there's no `num_sigs` slot table, so the
"pick a slot by fuse version" downgrade surface that `gpu_unlock_booter_patch()` relies on doesn't exist here either.
Furthermore, there's no public method for entering a debug fuse state on a retail card.

### 3.3 Decrypting the FMC — one route exhausted, still a negative result

The FMC is a `0x48`-byte plaintext header plus an encrypted body (code+data+`0xA00` manifest), signed with P-384/SHA-384;
the body has entropy 7.999, no nonce, and at most one repeated ECB block per image. The public SEC2 test-key #37
(AES-128-ECB, MD5-IV permutation family, `16!`) does not hold on GB202:

| Round | Coverage | Time (GPU0/GPU1) | Result |
|---|---|---|---|
| zero-block KAT | full 16! | 442.5 / 440.2 s | none |
| FF-block KAT | full 16! | 443.2 / 440.9 s | none |
| last-round-key transform | full 16! | 555.4 / 553.3 s | none |
| FMC `c09` × five modes | full 16! | 1,902 s | 0 hits |
| FMC `c11` × five modes | full 16! | 1,907 s | 0 hits |

(Five modes = ECB, zero-IV CBC, header-as-IV CBC, CTR starting at 0, CTR starting at 1. The earlier "first block
looks like a header" filter previously mis-rejected the correct key when the first block happened to be RISC-V
code; it has since been replaced with a 16-bit parcel scorer trained on plaintext GSP-RM code, with a precise
false-positive rate of `1.2e-14`.)

This result only covers the MD5-IV permutation family × the modes above, not "every AES mode/key source."
The production FMC key is most likely `csecret(6)` held in SCP hardware, and not software-recoverable.

### 3.4 Other gates, and why each one doesn't work

| Gate | Result |
|---|---|
| GSP-RM (PL2) writes FEAT directly | Write is dropped; PL2 is too late. A patchable GSP-RM is only useful as a foothold for other probes |
| CUDA debugger-class write | The class can read the block, writes are still dropped |
| Flashing the VBIOS | VBIOS is signed; and the VBIOS doesn't contain the FEAT address at all |
| Changing fuses | Boot fuse check fails |
| Voltage glitching | No public method |
| `SM_ISSUE_RATE_MODIFIER` (`0x504204`) | Writable but inert (reasserted on context init) |
| FECS doorbell (`0x409800`) | Host can send commands and gets a completion echo back, but the known command set has no selector field; an unassigned ID causes an FECS fatal |
| Per-SM selector | Only the global FEAT block has been probed; a per-SM copy may gate differently, work hasn't continued past reaching a caller-owned RM channel |

## 4. Surfaces still open (reprioritized after upstream reshuffling)

1. **Suspend/resume trust surface**: SR state is 205.875 MiB per card (`0xcde0000`), entropy 7.9998;
   the SR descriptors and page tables haven't been taken apart. SR reuses the cold-boot COT and the
   already-mapped GSP-RM — only the resumed **state** can change what runs — making the trust surface
   wider here than on the cold path.
2. **FSP/FMC parser**: the checking surface from §2 above has been mapped; the FSP frame format, the
   11-step heap-size lever, and the vBIOS app `0x23` tail still need work. On GB205 (`10de:2f18`, VBIOS `98.05.31.00.44`),
   a read-only `--prom-bit` scan (now merged into both `ssdiag` and the Linux `diag-unlock.py`) of the
   1 MiB `NV_PROM` window at `BAR0+0x300000` shows: the classic Turing/Ampere/Ada App IDs
   (`0x01/0x05/0x08/0x45/0x49/0x85`) have all disappeared; the microcode table (35 slots: 29 empty + 6
   non-empty) has switched to new numbering with an 80 B **V6 descriptor**; within the window, 4 entries
   (`0x07/0x15/0x19` and `app 0x23` `target=0x0e`) all have `vDesc bit2` set, and 2 entries
   (`0x18/0x24`) fall outside the 1 MiB `NV_PROM` window; based on a full ROM export from the same card, the
   6/6 80 B V6 field mappings have been filled in (`0x07/0x23/0x18` has an `0xA00` residual, the `+30`
   tags `0x23=BHUB`/`0x24=_RUN`, and the `0x19/0x15` secondary 20 B manifest's S/T space arithmetic closes),
   see [GB205 measurement archive](evidence/gb205-2f18/README.md) and
   [V6 descriptor reverse-engineering notes](evidence/gb205-2f18/v6-descriptor-re.md).
3. **Per-SM selector**: requires a caller-owned RM channel; not yet done.

Upstream's criteria for "counts as unlocked" (which we can borrow directly as our own acceptance test):
the clamp bit reported by the driver's rate getter reads 0; BF16 issue rate is near ~440 TF/s with a paired
GEMM and numeric check passing; the unlock survives an FLR, a driver reload, and device re-enable with no
GPU/GSP errors from the driver; and it reproduces on a second cold boot and on a second card.

## 5. Target: the PRO 6000 proves it's product segmentation, not silicon

The RTX PRO 6000 (`10de:2bb1`, 96 GB), on the same GB202 die:

- BF16→FP32 **518.0 TF/s**, FP16→FP16 515.0 (vendor whitepaper 503.8, within 3%);
- **`FEAT_READOUT_1 = 0`**, every arithmetic-rate fuse is 0;
- its FEAT block is **still a PL3-only write gate** (same `0xfffffb8f`).

So "full speed" isn't a different silicon state, just a different set of fuse values — the missing
primitive is still PL3 execution.

## 6. Readable register surface (the part added to the tooling this round)

`0x823xxx` is Blackwell's FEAT block (different from Turing's `0x4096xx`; those four Turing rows
come back as badf on the 50 series — that's data in itself). This round added the following read-only
rows into ssdiag / diag-unlock / efi SAMPLE:

| Group | Offset |
|---|---|
| FEAT override words | `0x823800/04/08/0C/10/14/18/1C/20/24/28/2C` |
| Rate fuses | `0x8207D4/D8/DC/E0/E4/E8/EC`, `0x82059C`, `0x820224` |
| Override master gate/enable | `0x8203F0`, `0x820040`, `0x8200FC` (`FUSE_SS_PLM`, note: **not** the effective gate) |
| Corroborating evidence | `0x82038C` (Quadro secure write), `0x504204` (inert modifier), `0x8403C4` (SEC2 PLM) |
| PROM BIT metadata (optional `--prom-bit`) | `0x300000..0x3FFFFC` (1 MiB `NV_PROM`, read-only across platforms in `ssdiag` / `diag-unlock.py`, outputs structural metadata only, never dumps firmware bytes, and must not be combined with `--reapply` / `--fuserows`); also note: the first ~207 KiB of Blackwell PROM is almost entirely `0xFF` (GB205 has only `PROM+0x0=0xffffc04c` as non-all-ones); `loader/src/sample.rs`'s first-64-KiB CRC32 now warns on this kind of near-all-`0xFF` leading padding so it isn't mistaken for a VBIOS fingerprint |

Reading discipline:

1. **Zero does not mean unclamped.** `FUSE_EN_SW_OVERRIDE=0` only governs CTRL_OPT floorsweeping,
   not the rate selector; both the 170HX and the 4090 unlocked successfully while it was 0.
2. **`FUSE_SS_PLM=0xfffffbff` is not the effective gate.** An FLR resets it to
   `0x80842bcf` (equivalent to `FEAT_OVR_PLM`), after which it locks back to `0xfffffbff` and the FEAT PLM
   locks back to `0xfffffb8f`.
3. **Non-zero SS0/SS1 does not mean unlocked.** At factory, every enable bit (nibble bit 3) is clear,
   and the fuse selector takes effect; a non-zero word is pre-driver shadow state — it can change between
   cold boots but stays constant within one boot. Example: GB206 `SS0=0x06277073`
   (`3 7 0 7 7 2 6 0`), `SS1=0x00025005`.
4. **Decode `READOUT_1` using the bit-offset table in §1.1, and print it as "field, not rate" per §1.2.**
5. Unlock is still judged only by `SS0==0x88888888 && SS1==0x8`; on the 50 series this can only be produced
   transactionally, so ssdiag's `--reapply` correctly gets REFUSED on the 50 series (the PLM is not open).

## 7. Where this project stands

- **The transactional path is unchanged**: `asset_family()` doesn't include `0x2bxx`, and `tx_one_card`
  continues to report "no asset family mapping - skipping." This skip is correct, not a defect.
- **The read-only path has been filled in**: the efi SAMPLE table, ssdiag's FEAT/fuse rows, and
  diag-unlock's equivalent surface. The three badf buckets remain as before (0x5040 privileged /
  0x1100 undecoded / 0x20xx floorswept).
- **The first brick needed to get through the gate in the future** is any one of:
  1. A plaintext or decryptable GB20x PL3 carrier (booter or FMC);
  2. New evidence about the FMC's encryption mode/key (a new driver family, or a cross-version or
     cross-card comparison);
  3. An exploitable flaw in the FMC parser (tampering with host input without altering the signed image).
- Even with a carrier in hand, it would still mean per-chip re-extraction and re-auditing of gadget
  addresses — the lesson from a GA102 payload HALTing on AD102 will only be harsher on Blackwell.

## 8. Sources and licensing

- Measured data: the two capture logs from issue #168 and `gpu-unlock-gb206` (GPL-2.0;
  the tooling is derived from `diagnostics/peek/gpu_peek.c` in `JustAResearcher/gpu-unlock-ada`).
- Boot chain/keys/parser: `shuttie/bf16-unlock-blackwell-research` (text under CC BY 4.0,
  tooling under MIT/GPL-2.0), negative results from 87 experiments and a four-layer key table.
- Booter dispatch and "missing debug booter": `phiraml/gpu-unlock-blackwell` (MIT).
- GB202/GB203M comparison values and cross-part samples: `JustAResearcher/gpu-unlock-ada` issue #12.
- Mobile GB206 `2d58` read-only sample and L2 closure: [#283](https://github.com/physicsdolphin/nv-uefi-unlocker/issues/283) (2026-11-22/23, zero writes; includes full `--prom-bit` metadata).
- Disclaimer: all of the above are readings and static evidence — there is no successful unlock of the
  50 series; this repo does not support the 50 series on the transactional path until the first brick
  above appears.
