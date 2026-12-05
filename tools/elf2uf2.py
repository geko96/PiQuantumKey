#!/usr/bin/env python3
"""Converts the firmware ELF into a UF2 image for the RP2350 (Pico 2 / Pico 2 W).

    python3 tools/elf2uf2.py <firmware.elf> <firmware.uf2>

Only the Python standard library is needed. `picotool uf2 convert` produces an
equivalent file and can be used instead.
"""
import struct
import sys

UF2_MAGIC_START0 = 0x0A324655
UF2_MAGIC_START1 = 0x9E5D5157
UF2_MAGIC_END = 0x0AB16F30
UF2_FLAG_FAMILY_ID_PRESENT = 0x00002000
RP2350_ARM_S_FAMILY_ID = 0xE48BFF59
PAGE = 256
FLASH_START = 0x10000000
FLASH_END = 0x10400000
PT_LOAD = 1


def load_segments(elf):
    if elf[:4] != b"\x7fELF" or elf[4] != 1 or elf[5] != 1:
        sys.exit("not a 32-bit little-endian ELF file")
    e_phoff, = struct.unpack_from("<I", elf, 0x1C)
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 0x2A)
    for i in range(e_phnum):
        p_type, p_offset, _vaddr, p_paddr, p_filesz = struct.unpack_from(
            "<IIIII", elf, e_phoff + i * e_phentsize)
        if p_type == PT_LOAD and p_filesz:
            yield p_paddr, elf[p_offset:p_offset + p_filesz]


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    with open(sys.argv[1], "rb") as f:
        elf = f.read()

    pages = {}
    for addr, data in load_segments(elf):
        if not (FLASH_START <= addr and addr + len(data) <= FLASH_END):
            sys.exit(f"segment at {addr:#x} is outside the flash")
        for i, byte in enumerate(data):
            page = (addr + i) & ~(PAGE - 1)
            pages.setdefault(page, bytearray(PAGE))[(addr + i) & (PAGE - 1)] = byte
    if FLASH_START not in pages:
        sys.exit("image does not start at the beginning of flash")

    addrs = sorted(pages)
    with open(sys.argv[2], "wb") as out:
        for n, addr in enumerate(addrs):
            block = struct.pack(
                "<IIIIIIII", UF2_MAGIC_START0, UF2_MAGIC_START1,
                UF2_FLAG_FAMILY_ID_PRESENT, addr, PAGE, n, len(addrs),
                RP2350_ARM_S_FAMILY_ID)
            block += bytes(pages[addr]).ljust(476, b"\x00")
            block += struct.pack("<I", UF2_MAGIC_END)
            out.write(block)
    print(f"{sys.argv[2]}: {len(addrs)} blocks, {len(addrs) * PAGE} bytes of flash "
          f"({addrs[0]:#x}..{addrs[-1] + PAGE:#x})")


if __name__ == "__main__":
    main()
