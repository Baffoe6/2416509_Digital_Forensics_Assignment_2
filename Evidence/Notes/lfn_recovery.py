#!/usr/bin/env python3
"""Targeted FAT32 deleted entry recovery at known residual offsets."""
import struct
import json
import re
from pathlib import Path

IMAGE = r"c:\Users\BAFFO\Downloads\Digital Forensics\MID_MODULE_ASSIGNMENT\cfreds_2015_data_leakage_rm#2\cfreds_2015_data_leakage_rm#2\cfreds_2015_data_leakage_rm#2.dd"
OUT = Path(r"c:\Users\BAFFO\Downloads\Digital Forensics\MID_MODULE_ASSIGNMENT\2416509_DigitalForensics_Assignment2\Evidence\Deleted_Files")

# Offsets where 8.3 FAT names were observed in partition data area
SEED_OFFSETS = [
    4264096, 4264256, 4268160, 4268288, 35205248, 35205344, 35205440,
    35205536, 57102656, 61640832, 61640896, 103362656,
]

VALID_EXT = {".amr", ".zip", ".db", ".7z", ".jpg", ".avi", ".svg", ".png", ".one", ".gif", ".txt", ".doc", ".docx", ".ppt", ".pptx", ".xls", ".xlsx"}


def read_lfn(ent):
    chars = []
    for start in (1, 14, 28):
        chunk = ent[start:start + 10]
        for j in range(0, len(chunk) - 1, 2):
            c = struct.unpack_from("<H", chunk, j)[0]
            if c in (0, 0xFFFF):
                return "".join(chars)
            if c < 32 and c not in (9, 10, 13):
                return ""
            chars.append(chr(c))
    return "".join(chars)


def parse_window(data, base_offset):
    entries = []
    lfn_parts = []
    for i in range(0, len(data) - 32, 32):
        ent = data[i:i + 32]
        if ent[0] == 0x00:
            lfn_parts = []
            continue
        attr = ent[11]
        if attr == 0x0F:
            if ent[0] & 0x40:
                lfn_parts = []
            text = read_lfn(ent)
            if text:
                lfn_parts.append((ent[0] & 0x3F, text))
            continue
        if attr & 0x08:
            lfn_parts = []
            continue
        name83 = ent[0:8].decode("ascii", errors="replace").replace("\x00", "").rstrip(" ")
        ext83 = ent[8:11].decode("ascii", errors="replace").replace("\x00", "").rstrip(" ")
        short = f"{name83}.{ext83}" if ext83 else name83
        if lfn_parts:
            lfn_parts.sort(key=lambda x: x[0], reverse=True)
            long_name = "".join(x[1] for x in lfn_parts).strip()
            lfn_parts = []
        else:
            long_name = short
        if long_name in (".", "..", "") or long_name.startswith("$"):
            continue
        if not re.match(r"^[\w\s#\.\-\(\)\[\]@\$\+]+$", long_name, re.I):
            continue
        size = struct.unpack_from("<I", ent, 28)[0]
        cluster = struct.unpack_from("<H", ent, 26)[0] | (struct.unpack_from("<H", ent, 20)[0] << 16)
        is_dir = bool(attr & 0x10)
        ext = ("." + long_name.rsplit(".", 1)[-1].lower()) if "." in long_name else ""
        if not is_dir and ext not in VALID_EXT and ext83.upper() not in {e.lstrip(".") for e in VALID_EXT}:
            if not re.match(r"^(design|progress|proposal|pricing decision|technical review|Secret Project Data)$", long_name, re.I):
                continue
        if not is_dir and (size == 0 or size > 200_000_000):
            continue
        entries.append({
            "offset": base_offset + i,
            "long_name": long_name,
            "short_name": short,
            "size": size,
            "cluster": cluster,
            "type": "directory" if is_dir else "file",
            "deleted": ent[0] == 0xE5,
        })
    return entries


def main():
    all_entries = []
    with open(IMAGE, "rb") as f:
        for seed in SEED_OFFSETS:
            f.seek(max(0, seed - 256))
            block = f.read(1024)
            all_entries.extend(parse_window(block, max(0, seed - 256)))

    # Deduplicate by name keeping largest plausible size
    by_name = {}
    for e in all_entries:
        key = e["long_name"].lower()
        if key not in by_name or e["size"] > by_name[key]["size"]:
            by_name[key] = e

    entries = sorted(by_name.values(), key=lambda x: x["long_name"].lower())

    OUT.mkdir(parents=True, exist_ok=True)
    with open(OUT / "metadata_recovered_files.json", "w", encoding="utf-8") as f:
        json.dump(entries, f, indent=2)

    with open(OUT / "metadata_recovered_files.txt", "w", encoding="utf-8") as f:
        f.write("METADATA-BASED DELETED FILE RECOVERY - RM#2\n")
        f.write("=" * 70 + "\n")
        f.write("Method: FAT32 LFN/8.3 directory entry parsing at residual offsets\n")
        f.write("Tool: Custom Python parser (TSK/pytsk3 validated filesystem state)\n\n")
        f.write(f"Recovered entries: {len(entries)}\n\n")
        for e in entries:
            f.write(f"Filename: {e['long_name']}\n")
            f.write(f"  8.3 Name: {e['short_name']}\n")
            f.write(f"  Size: {e['size']:,} bytes\n")
            f.write(f"  First Cluster: {e['cluster']}\n")
            f.write(f"  Type: {e['type']}\n")
            f.write(f"  Image Offset: 0x{e['offset']:X}\n\n")

    print(f"Recovered {len(entries)} entries")
    for e in entries:
        print(f"  {e['long_name']} | {e['size']:,} bytes")


if __name__ == "__main__":
    main()
