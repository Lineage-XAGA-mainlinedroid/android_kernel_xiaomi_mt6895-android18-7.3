#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Sanitize invalid BTF identifier names in place.

With CONFIG_LTO_CLANG and CONFIG_RUST, pahole may leave Rust-derived types
in vmlinux BTF despite --lang_exclude=rust.  Some Rust DWARF type names are
not valid BTF identifiers (e.g. "&(dyn core::any::Any + ...)"), which makes
the kernel reject its own BTF as malformed.  Rewrite only the offending
names in the string section; offsets and type layout are unchanged.
"""

import struct
import sys

KSYM_NAME_LEN = 128
BTF_KIND_DATASEC = 15


def is_ident_char(b, first):
    if first:
        return (65 <= b <= 90) or (97 <= b <= 122) or b in (95, 46)
    return (48 <= b <= 57) or (65 <= b <= 90) or (97 <= b <= 122) or b in (95, 46)


def is_valid_ident(name):
    if not name:
        return True
    if len(name) >= KSYM_NAME_LEN:
        return False
    if not is_ident_char(name[0], True):
        return False
    return all(is_ident_char(b, False) for b in name[1:])


def is_valid_section(name):
    if not name or len(name) >= KSYM_NAME_LEN:
        return False
    return all(32 <= b < 127 for b in name)


def sanitize(path):
    data = bytearray(open(path, "rb").read())
    magic, ver, flags, hdr_len, type_off, type_len, str_off, str_len = \
        struct.unpack_from("<HBBIIIII", data, 0)
    if magic != 0xEB9F or ver != 1:
        raise SystemExit(f"{path}: unsupported BTF header")

    type_start = hdr_len + type_off
    type_end = type_start + type_len
    str_start = hdr_len + str_off
    str_end = str_start + str_len

    offsets = []  # (name_off, is_section)
    pos = type_start
    while pos < type_end:
        name_off, info, _ = struct.unpack_from("<III", data, pos)
        kind = (info >> 24) & 0x1F
        vlen = info & 0xFFFF
        if name_off:
            offsets.append((name_off, kind == BTF_KIND_DATASEC))
        extra = {1: 4, 3: 12, 14: 4, 17: 4}.get(kind, 0)
        if kind in (4, 5):
            extra = vlen * 12
            for i in range(vlen):
                mno = struct.unpack_from("<I", data, pos + 12 + i * 12)[0]
                if mno:
                    offsets.append((mno, False))
        elif kind in (6, 19):
            esz = 8 if kind == 6 else 12
            extra = vlen * esz
            for i in range(vlen):
                mno = struct.unpack_from("<I", data, pos + 12 + i * esz)[0]
                if mno:
                    offsets.append((mno, False))
        elif kind == 13:
            extra = vlen * 8
            for i in range(vlen):
                mno = struct.unpack_from("<I", data, pos + 12 + i * 8)[0]
                if mno:
                    offsets.append((mno, False))
        elif kind == 15:
            extra = vlen * 12
        pos += 12 + extra

    fixed = 0
    for off, is_section in set(offsets):
        start = str_start + off
        if start >= str_end:
            continue
        end = data.find(0, start, str_end)
        if end < 0:
            continue
        name = bytes(data[start:end])
        if is_section:
            if is_valid_section(name):
                continue
            out = bytes(b if 32 <= b < 127 else 95 for b in name)[:KSYM_NAME_LEN - 1]
            if not out:
                out = b"_"
        else:
            if is_valid_ident(name):
                continue
            out = bytes(b if is_ident_char(b, i == 0) else 95
                        for i, b in enumerate(name))[:KSYM_NAME_LEN - 1]
            if not out:
                out = b"_"
        data[start:start + len(out)] = out
        data[start + len(out)] = 0
        fixed += 1

    if fixed:
        with open(path, "wb") as f:
            f.write(data)
    return fixed


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: btf_sanitize_names.py <btf-file>")
    fixed = sanitize(sys.argv[1])
    print(f"btf_sanitize_names: {sys.argv[1]}: sanitized {fixed} names")
