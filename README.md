# Hanshow Nebular 154R-N — firmware reverse engineering notes

Reverse-engineering notes for the **Hanshow Nebular 154R-N (C3HB)** electronic shelf label
(1.54", 200×200, black/white/red e-paper), built around a **Telink TLSR825x-family SoC**
(marked HS9118; `CHIPID` reports `0x5562`), 512 KB external-style PUYA flash
(JEDEC `0x856013`).

Goal of the project: drive these tags **without the Hanshow back-end** — ideally push images
to a *still-stock* tag over the air. Short version of the result: the **display/command
layer is fully documented below**, but over-the-air control of a stock tag is blocked by an
**AES-128-encrypted downlink** whose key is provisioned per deployment inside a closed
commercial system. For actually *using* these tags, flash [OpenEPaperLink](https://github.com/OpenEPaperLink/OpenEPaperLink)
once over the wire — that remains the practical path.

> **No firmware binary is included.** The stock firmware is Hanshow's copyright; only original
> analysis, offsets and own tooling are published here. This is interoperability research on
> privately owned hardware.

---

## 1. Getting the firmware out (SWS, with error correction)

- Read over the Telink **SWS** single-wire interface using an **ESP32-S3 (N16R8)** running
  [`kruzio1985/SwsProgrammer-N16R8`](https://github.com/kruzio1985/SwsProgrammer-N16R8).
  Wiring: `GPIO42 –[~1 kΩ]– SWS`, `GPIO41 –[~1 kΩ]– NRST`, `3V3 – VCC`, `GND – GND`.
- The UART "paper" flasher is **write-only** (`TX-SWS`); it cannot read. The SWS programmer can.
- **SWS reads are noisy (~1 % random byte errors)**, and the *second half* of a 1 MB dump
  frequently loses sync (~40–50 % garbage). Do **not** trust a single dump.
- A 512 KB chip read as 1 MB returns the **same 512 KB twice** (address wrap) — a free
  internal checksum. Take several full dumps, keep only the halves that agree with consensus,
  and **majority-vote per byte**. It took 5 clean half-reads to reach a 512 KB image with
  **0 unresolved bytes** (verified: the two 512 KB mirror halves must be byte-identical).

## 2. Disassembly setup (Ghidra + TC32)

- TC32 is Telink's own ISA — **not** ARM Thumb. Capstone/Thumb produces garbage; only Ghidra
  with the **TC32 processor module** ([`trust1995/Ghidra_TELink_TC32`](https://github.com/trust1995/Ghidra_TELink_TC32),
  building on [`rgov/Ghidra_TELink_TC32`](https://github.com/rgov/Ghidra_TELink_TC32)) decodes it.
- Import as **Raw Binary**, language **Telink_TC32**, base `0x0`; give the block **Execute**.
- Memory map: code runs **XIP from flash**; a 12 KB **ram_code** block is copied from
  flash `0xD000` to **SRAM `0x840000`** at boot (copy routine near `FUN_0001fa40`). To resolve
  calls into ram_code, add an SRAM block at `0x840000` **initialised from flash offset
  `0xD000`** (File Bytes), length `0x2F00`.
- The TC32 decompiler silently drops **table-based loops** (e.g. CRC) — the lookup table in the
  binary is the reliable fingerprint, not the decompiled body.

## 3. Flash / image layout

| Region | Contents |
|---|---|
| `0x00000` | Bootloader image (`KNLT` header at +0x08). Boot/OTA decision uses constants `0x12345678` (@`0x8668`) and OTA marker `0x66886688` (@`0x866C`); OTA staging marker checked at `0x7C000`. |
| `0x0D000` | Main application image (`KNLT`), with the ram_code portion copied to SRAM `0x840000`. |
| `0x0A888` | CRC-16/CCITT table (application). |
| `0x276E4` | RF sync word `1f 7c f0 c1 07`. |
| `0x276EC` | CRC-16/CCITT table (RF). |
| `0x276CC` | RF event-handler pointer table (6 entries). |
| config sector | Per-tag provisioning: a `0x40` "normal boot" marker, a per-tag address/pairing value, a per-tag ID, and the barcode (ASCII). Redacted here (device-specific). |

KNLT image header: reset vector at +0x00, `"KNLT"` at +0x08, `ram_code_size/16` at +0x0C,
IRQ vector at +0x10, binary size at +0x18.

## 4. Display command — image upload (the main result)

Handler `FUN_00017D08` ("osd 15" per its error string). Images are written into one of **8 slots**
(an 8 × 11-byte table). Command structure, as consumed by the tag:

**19-byte header**

| Offset | Field |
|---|---|
| 5 | slot index (0–7) |
| 7 | flags (low nibble = mode) |
| 11–12 | image/object id (uint16, must match the slot's stored id) |
| 17 | block count |
| 18 | block size, in units of 512 bytes |

**Then `block_count` blocks**, each prefixed by a **10-byte descriptor**:

| Offset | Field |
|---|---|
| 0–3 | uncompressed length |
| 4–5 | **CRC-16** of the (decompressed) block |
| 6–9 | on-wire length + flag; **bit 31 set = compressed**, low 31 bits = on-wire length |

For each block the tag fills a 6144-byte (`0x1800`) buffer with `0xFF`, loads the data
(decompressing if bit 31 is set — raw works too, compression is not required to build a valid
command), **verifies the CRC**, and writes it to the display at offset
`block_index × block_size × 0x200`.

**CRC = CRC-16/XMODEM** — polynomial `0x1021`, init `0x0000`, MSB-first, no reflection, no final
XOR. Verified against the standard check value `CRC("123456789") = 0x31C3` and against both
on-chip tables.

```python
# CRC-16/CCITT (XMODEM) table + update, matching the on-chip tables @0x0A888 / @0x276EC
def _tab():
    t = []
    for i in range(256):
        c = i << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) if (c & 0x8000) else (c << 1)
            c &= 0xFFFF
        t.append(c)
    return t
TAB = _tab()

def crc16_xmodem(data, crc=0):
    for b in data:
        crc = ((crc << 8) & 0xFFFF) ^ TAB[((crc >> 8) ^ b) & 0xFF]
    return crc
```

## 5. RF stack

- PHY: **2.4 GHz, channel 2 = 2401.0 MHz, Telink `PRIVATE_500K` GFSK**, preamble `AA AA AA AA`
  (@`0x25F14`), sync word `1f 7c f0 c1 07` (@`0x276E4`). Uplink 500 kbps / downlink 100 kbps.
  (RF parameters corroborate slurdge's over-the-air capture — see credits.)
- RF event dispatcher `FUN_00023dbe`: `ev = get_event(); if (ev < 6) handler_table[ev]();`
  where `handler_table` is the pointer table @`0x276CC`. The six handlers are small HW-register
  state switches (RX/TX/idle), e.g. poking register `0x80122B`.
- Channel/TX setup `FUN_000241c0`: writes a command register, derives the channel from its
  argument, loads the sync word.
- Heartbeat/uplink framing (CTRL `0x81` normal, `0x84` table, `0x82` reed, `0x83` request) was
  previously documented by dustybee; not re-derived here.

## 6. The wall: AES-128 on the downlink

`FUN_000250d8(key_ptr, data_ptr, out_ptr)` drives the **Telink hardware AES engine**
(control `0x800540`, data I/O `0x800548`, 16-byte key block at `0x800550`): load 16-byte key,
stream data, read 16-byte result. It is reached through a wrapper at `0x2480e` in the RF code.

So the **downlink is AES-128 encrypted**, consistent with the community consensus that the
stock Hanshow protocol is proprietary *and encrypted*. To inject an image into a stock tag you
need the key — and:

- The key is **not resident** in the AES registers at idle (confirmed live — see §7); it is
  loaded only during an actual decryption, which only happens when a Hanshow access point
  (driven by the back-end) sends the tag a real packet.
- The key is **provisioned per tag/deployment** and belongs to the store system the tag once
  lived in. It is not contained in any software one can obtain.
- Hanshow access points (HS_C09959 Gen3, HS_C09851 Gen2, USB gateways HS_C09978/79) only
  **forward** commands from the back-end server ("ESL-Working"); there is no standalone or
  self-service mode and no usable trial.

Net result: **over-the-air control of a stock tag is not achievable without the full,
licensed Hanshow back-end plus that tag's provisioned key.** This is a deliberate security
property (preventing unauthorised price changes), not an oversight.

## 7. Live debugging over SWS (useful tooling)

The SWS programmer's `MSPIR <addr> [n]` / `MSPIW` read/write **arbitrary live memory** of the
running chip (SRAM and MMIO), not just flash. Gotcha: **the address argument is DECIMAL.**

- SRAM `0x840000` → `MSPIR 8650752 32` — returns the live ram_code (matches flash `0xD000`),
  confirming the read path and that the chip booted.
- AES key register `0x800550` → `MSPIR 8389968 16` — all zero at idle (unpaired tag → no
  active decryption → no key loaded).

This would be the way in *if* a Hanshow base station were available: trigger a real downlink,
then read the key register mid-operation.

## 8. What works instead

Flash [OpenEPaperLink](https://github.com/OpenEPaperLink/OpenEPaperLink) (`ATC_BLE_OEPL` for the
BLE-capable TLSR variant) **once over the wire**, then drive the tag from your own AP /
Home Assistant. OEPL replaces the closed stack entirely — no keys, no back-end, no cloud.

## Credits / prior work

- [slurdge.org — "Hacking Hanshow Nebular ESL for fun and fun"](https://www.slurdge.org/posts/hacking-hanshow-nebular-for-fun-and-fun/) — boot/OTA decompilation and RF capture.
- [dustybee/HanshowESL](https://github.com/dustybee/HanshowESL) — RF protocol / heartbeat (RX side).
- [trust1995/Ghidra_TELink_TC32](https://github.com/trust1995/Ghidra_TELink_TC32) and [rgov/Ghidra_TELink_TC32](https://github.com/rgov/Ghidra_TELink_TC32) — Ghidra TC32 processor module.
- [kruzio1985/SwsProgrammer-N16R8](https://github.com/kruzio1985/SwsProgrammer-N16R8) — ESP32-S3 SWS programmer/dumper.
- [atc1441](https://atc1441.github.io/) — `ATC_BLE_OEPL` firmware.
- [OpenEPaperLink](https://github.com/OpenEPaperLink/OpenEPaperLink) and pvvx's TLSR tooling.

*Contributions/corrections welcome — especially from anyone with a Hanshow base station who
can capture a live encrypted downlink.*
