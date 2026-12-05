#!/usr/bin/env python3
"""Parse raw FAT32 directory entries from RM#2 image for deleted file recovery."""
import struct
import datetime
from pathlib import Path

IMAGE = r"c:\Users\BAFFO\Downloads\Digital Forensics\MID_MODULE_ASSIGNMENT\cfreds_2015_data_leakage_rm#2\cfreds_2015_data_leakage_rm#2\cfreds_2015_data_leakage_rm#2.dd"
OUT = Path(r"c:\Users\BAFFO\Downloads\Digital Forensics\MID_MODULE_ASSIGNMENT\2416509_DigitalForensics_Assignment2\Evidence\Deleted_Files")
PART_OFFSET = 65536


def parse_dir_entry(data, base_offset):
    entries = []
    lfn_parts = []
    i = 0
    while i + 32 <= len(data):
        ent = data[i:i + 32]
        attr = ent[11]
        if ent[0] == 0x00:
            break
        if ent[0] == 0xE5:
            i += 32
            continue
        if attr == 0x0F:  # LFN
            seq = ent[0] & 0x3F
            name_chars = []
            for start in (1, 14, 28):
                chunk = ent[start:start + 10]
                for j in range(0, 10, 2):
                    c = struct.unpack_from("<H", chunk, j)[0]
                    if c == 0 or c == 0xFFFF:
                        break
                    name_chars.append(chr(c))
            lfn_parts.append((seq, "".join(name_chars)))
            i += 32
            continue
        # 8.3 entry
        name83 = ent[0:8].decode("ascii", errors="replace").strip()
        ext = ent[8:11].decode("ascii", errors="replace").strip()
        filename = f"{name83}.{ext}" if ext else name83
        if lfn_parts:
            lfn_parts.sort(key=lambda x: x[0], reverse=True)
            long_name = "".join(p[1] for p in lfn_parts)
            lfn_parts = []
            filename = long_name.rstrip("\x00")
        else:
            filename = filename.rstrip(".")
        if filename in ("", ".", ".."):
            i += 32
            continue
        file_size = struct.unpack_from("<I", ent, 28)[0]
        cdate = struct.unpack_from("<H", ent, 22)[0]
        ctime = struct.unpack_from("<H", ent, 14)[0]
        mdate = struct.unpack_from("<H", ent, 24)[0]
        mtime = struct.unpack_from("<H", ent, 16)[0]
        first_cluster = struct.unpack_from("<H", ent, 26)[0] | (struct.unpack_from("<H", ent, 20)[0] << 16)
        deleted = ent[0] == 0xE5
        entries.append({
            "offset": base_offset + i,
            "filename": filename,
            "size": file_size,
            "first_cluster": first_cluster,
            "attributes": attr,
            "is_directory": bool(attr & 0x10),
            "is_volume_label": bool(attr & 0x08),
            "deleted_marker": deleted,
        })
        i += 32
    return entries


def fat_datetime(raw_date, raw_time):
    if raw_date == 0:
        return ""
    day = raw_date & 0x1F
    month = (raw_date >> 5) & 0x0F
    year = ((raw_date >> 9) & 0x7F) + 1980
    hour = (raw_time >> 11) & 0x1F
    minute = (raw_time >> 5) & 0x3F
    second = (raw_time & 0x1F) * 2
    try:
        return datetime.datetime(year, month, day, hour, minute, second).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return ""


def scan_image_for_dir_entries():
    found = []
    with open(IMAGE, "rb") as f:
        img = f.read()
    # Scan partition area (first 1GB FAT partition)
    part = img[PART_OFFSET:PART_OFFSET + 1024 * 1024 * 1024]
    # Look for directory entry signatures - scan every 512 bytes in data region
    bps = 512
    spc = 8
    reserved = struct.unpack_from("<H", part, 0x0E)[0]
    num_fats = part[0x10]
    fat_size = struct.unpack_from("<I", part, 0x24)[0]
    root_cluster = struct.unpack_from("<I", part, 0x2C)[0]
    data_start = (reserved + num_fats * fat_size) * bps
    # Scan root and data area for 32-byte aligned directory structures
    for off in range(0, min(len(part), 400_000_000), 32):
        chunk = part[off:off + 512]
        if len(chunk) < 32:
            break
        # Heuristic: valid 8.3 name chars or LFN
        ent = chunk[:32]
        if ent[0] in (0x00, 0xE5) or ent[11] in (0x0F, 0x20, 0x10, 0x01, 0x08):
            entries = parse_dir_entry(chunk, PART_OFFSET + off)
            for e in entries:
                if e["is_volume_label"]:
                    continue
                if e["filename"] and not e["filename"].startswith("$"):
                    e["scan_offset"] = PART_OFFSET + off
                    found.append(e)
    # Deduplicate by filename+size
    unique = {}
    for e in found:
        key = (e["filename"].lower(), e["size"])
        if key not in unique:
            unique[key] = e
    return list(unique.values())


def main():
    entries = scan_image_for_dir_entries()
    out_file = OUT / "fat_directory_entry_recovery.txt"
    OUT.mkdir(parents=True, exist_ok=True)
    with open(out_file, "w", encoding="utf-8") as f:
        f.write("FAT32 DIRECTORY ENTRY SCAN - DELETED/RESIDUAL ENTRIES\n")
        f.write("=" * 70 + "\n\n")
        f.write(f"Total unique entries recovered: {len(entries)}\n\n")
        for e in sorted(entries, key=lambda x: x["filename"].lower()):
            f.write(f"Filename: {e['filename']}\n")
            f.write(f"  Size: {e['size']:,} bytes\n")
            f.write(f"  First Cluster: {e['first_cluster']}\n")
            f.write(f"  Directory: {e['is_directory']}\n")
            f.write(f"  Image Offset: 0x{e['scan_offset']:X}\n\n")
    print(f"Recovered {len(entries)} unique directory entries")
    for e in sorted(entries, key=lambda x: x["filename"].lower())[:30]:
        print(f"  {e['filename']} ({e['size']:,} bytes)")


if __name__ == "__main__":
    main()
