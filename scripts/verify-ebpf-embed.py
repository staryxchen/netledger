#!/usr/bin/env python3

import re
import struct
import subprocess
import sys
from pathlib import Path

EM_BPF = 247
ET_REL = 1
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_REL = 9
SHF_EXECINSTR = 0x4
BPF_CALL = 0x85
BPF_PSEUDO_CALL = 1
HELPER_SKB_CGROUP_ID = 79
HELPER_GET_CURRENT_CGROUP_ID = 80
HELPER_SKB_ANCESTOR_CGROUP_ID = 83
HELPER_GET_CURRENT_ANCESTOR_CGROUP_ID = 123
FORBIDDEN_SYMBOLS = {
    "bpf_get_current_cgroup_id": HELPER_GET_CURRENT_CGROUP_ID,
    "bpf_get_current_ancestor_cgroup_id": HELPER_GET_CURRENT_ANCESTOR_CGROUP_ID,
}
ALLOWED_SYMBOLS = {
    "bpf_skb_cgroup_id": HELPER_SKB_CGROUP_ID,
    "bpf_skb_ancestor_cgroup_id": HELPER_SKB_ANCESTOR_CGROUP_ID,
}


def die(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def read_u16(buf: bytes, off: int) -> int:
    return struct.unpack_from("<H", buf, off)[0]


def read_u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def read_u64(buf: bytes, off: int) -> int:
    return struct.unpack_from("<Q", buf, off)[0]


def read_i32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<i", buf, off)[0]


def has_interp(path: Path) -> bool:
    out = subprocess.check_output(["readelf", "-l", str(path)], text=True)
    return any(re.match(r"\s*INTERP(\s|$)", line) for line in out.splitlines())


def parse_sections(buf: bytes) -> list[dict]:
    if buf[:4] != b"\x7fELF" or buf[4] != 2 or buf[5] != 1:
        die("BPF object is not ELF64 little-endian")
    if read_u16(buf, 18) != EM_BPF:
        die(f"BPF object machine is {read_u16(buf, 18)}, expected EM_BPF ({EM_BPF})")
    if read_u16(buf, 16) != ET_REL:
        die("BPF object is not a relocatable ELF")
    shoff = read_u64(buf, 40)
    shentsize = read_u16(buf, 58)
    shnum = read_u16(buf, 60)
    shstrndx = read_u16(buf, 62)
    if shentsize < 64:
        die("unexpected section header size")
    sections = []
    for index in range(shnum):
        base = shoff + index * shentsize
        sections.append(
            {
                "index": index,
                "name_off": read_u32(buf, base),
                "type": read_u32(buf, base + 4),
                "flags": read_u64(buf, base + 8),
                "offset": read_u64(buf, base + 24),
                "size": read_u64(buf, base + 32),
                "link": read_u32(buf, base + 40),
                "info": read_u32(buf, base + 44),
                "entsize": read_u64(buf, base + 56),
            }
        )
    if shstrndx >= len(sections):
        die("section name table is missing")
    names = sections[shstrndx]
    blob = buf[names["offset"] : names["offset"] + names["size"]]
    for section in sections:
        end = blob.find(b"\x00", section["name_off"])
        section["name"] = blob[section["name_off"] : end].decode("utf-8", "replace")
    return sections


def symbol_names(buf: bytes, sections: list[dict]) -> dict[int, str]:
    symtab = next((section for section in sections if section["type"] == SHT_SYMTAB), None)
    if symtab is None:
        return {}
    if symtab["link"] >= len(sections):
        die("symbol string table is missing")
    strings = sections[symtab["link"]]
    strtab = buf[strings["offset"] : strings["offset"] + strings["size"]]
    entsize = symtab["entsize"] or 24
    names = {}
    count = symtab["size"] // entsize
    for index in range(count):
        base = symtab["offset"] + index * entsize
        name_off = read_u32(buf, base)
        end = strtab.find(b"\x00", name_off)
        names[index] = strtab[name_off:end].decode("utf-8", "replace")
    return names


def helper_calls(buf: bytes, sections: list[dict], symbols: dict[int, str]) -> list[tuple[str, int, str]]:
    calls = []
    exec_sections = {
        section["index"]: section
        for section in sections
        if section["type"] == SHT_PROGBITS and section["flags"] & SHF_EXECINSTR
    }
    for section in exec_sections.values():
        if section["size"] % 8 != 0:
            die(f"section {section['name']} size is not a multiple of 8")
        start = section["offset"]
        for pc in range(0, section["size"], 8):
            code = buf[start + pc]
            src = buf[start + pc + 1] >> 4
            imm = read_i32(buf, start + pc + 4)
            if code == BPF_CALL and src != BPF_PSEUDO_CALL:
                calls.append((section["name"], imm, "imm"))
    for section in sections:
        if section["type"] not in (SHT_RELA, SHT_REL):
            continue
        if section["info"] not in exec_sections:
            continue
        target = exec_sections[section["info"]]
        entsize = section["entsize"] or (24 if section["type"] == SHT_RELA else 16)
        for index in range(section["size"] // entsize):
            base = section["offset"] + index * entsize
            offset = read_u64(buf, base)
            info = read_u64(buf, base + 8)
            sym_index = info >> 32
            name = symbols.get(sym_index, "")
            if offset + 4 > target["size"]:
                continue
            insn = target["offset"] + offset
            if buf[insn] != BPF_CALL:
                continue
            if name in FORBIDDEN_SYMBOLS:
                calls.append((target["name"], FORBIDDEN_SYMBOLS[name], name))
            elif name in ALLOWED_SYMBOLS:
                calls.append((target["name"], ALLOWED_SYMBOLS[name], name))
    return calls


def main() -> None:
    if len(sys.argv) != 3:
        die("usage: verify-ebpf-embed.py OUT_DIR BPF_ELF")
    out_dir = Path(sys.argv[1])
    bpf_path = Path(sys.argv[2])
    if not bpf_path.is_file():
        die(f"BPF ELF not found: {bpf_path}")
    blob = bpf_path.read_bytes()
    binaries = sorted(
        path
        for path in out_dir.iterdir()
        if path.is_file() and path.name.startswith("netledger-linux-")
    )
    if not binaries:
        die(f"no netledger-linux-* binaries in {out_dir}")
    for binary in binaries:
        if has_interp(binary):
            die(f"{binary.name} contains an ELF INTERP header and is not statically linked")
        offset = binary.read_bytes().find(blob)
        if offset < 0:
            die(f"{binary.name} does not contain the BPF ELF bytes")
        print(f"{binary.name}: no INTERP, embedded BPF ELF at offset {offset} ({len(blob)} bytes)")

    sections = parse_sections(blob)
    names = symbol_names(blob, sections)
    for sym in names.values():
        if sym in FORBIDDEN_SYMBOLS:
            die(f"BPF ELF symbol table contains forbidden helper {sym}")
    calls = helper_calls(blob, sections, names)
    seen = set()
    for section, imm, kind in calls:
        seen.add(imm)
        print(f"{section}: call {imm} ({kind})")
    if HELPER_SKB_CGROUP_ID not in seen:
        die("BPF ELF does not call helper 79 (bpf_skb_cgroup_id)")
    if HELPER_GET_CURRENT_CGROUP_ID in seen:
        die("BPF ELF calls helper 80 (bpf_get_current_cgroup_id)")
    if HELPER_GET_CURRENT_ANCESTOR_CGROUP_ID in seen:
        die("BPF ELF calls helper 123 (bpf_get_current_ancestor_cgroup_id)")
    if HELPER_SKB_ANCESTOR_CGROUP_ID not in seen:
        die("BPF ELF does not call helper 83 (bpf_skb_ancestor_cgroup_id)")
    print("bpf helpers: 79 present, 83 present, 80 absent, 123 absent")


if __name__ == "__main__":
    main()
