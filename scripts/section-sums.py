#!/usr/bin/env python3
"""Sums the sections of the objects in a release rlib, for the README's table of sizes.

Usage: section-sums.py <file.rlib>...
Each rlib is an `ar` archive of ELF32 objects. The sum of a kind is the `sh_size` of every section
of that kind that takes room in the file or in memory: text is `.text*`, read-only data is
`.rodata*`, `.data*` and `.bss*` are the rest. Debug and symbol sections are left out.
"""
import struct
import sys


def members(data):
    assert data[:8] == b"!<arch>\n"
    at = 8
    while at < len(data):
        header = data[at : at + 60]
        size = int(header[48:58])
        yield header[:16].decode().strip(), data[at + 60 : at + 60 + size]
        at += 60 + size + (size & 1)


def sections(obj):
    if obj[:4] != b"\x7fELF" or obj[4] != 1:
        return
    shoff, = struct.unpack_from("<I", obj, 32)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", obj, 46)
    table = [struct.unpack_from("<IIIIIIIIII", obj, shoff + i * shentsize) for i in range(shnum)]
    strings = table[shstrndx]
    for name, kind, flags, addr, off, size, *_ in table:
        end = obj.index(b"\0", strings[4] + name)
        yield obj[strings[4] + name : end].decode(), kind, size


def main():
    for path in sys.argv[1:]:
        sums = {"text": 0, "rodata": 0, "data": 0, "bss": 0}
        for name, member in members(open(path, "rb").read()):
            for section, kind, size in sections(member):
                if section.startswith(".text"):
                    sums["text"] += size
                elif section.startswith(".rodata"):
                    sums["rodata"] += size
                elif section.startswith(".data"):
                    sums["data"] += size
                elif section.startswith(".bss"):
                    sums["bss"] += size
        print(path.split("/")[-1], sums, "total", sum(sums.values()))


main()
