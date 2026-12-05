#!/usr/bin/env python3
"""FAT32 deleted-entry recovery for CFReDS RM#2."""
import json
import struct
import datetime
from pathlib import Path

import pytsk3

IMAGE = r"c:\Users\BAFFO\Downloads\Digital Forensics\MID_MODULE_ASSIGNMENT\cfreds_2015_data_leakage_rm#2\cfreds_2015_data_leakage_rm#2\cfreds_2015_data_leakage_rm#2.dd"
OUT = Path(r"c:\Users\BAFFO\Downloads\Digital Forensics\MID_MODULE_ASSIGNMENT\2416509_DigitalForensics_Assignment2\Evidence")
FAT_OFFSET = 65536  # partition start sector 128 * 512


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
        return f"{year}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{second:02d}"


def ts_to_str(ts):
    if not ts:
        return ""
    try:
        return datetime.datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OSError, ValueError, OverflowError):
        return str(ts)


def walk_inode(fs, inode, path="/", depth=0, max_depth=25):
    entries = []
    if depth > max_depth:
        return entries
    try:
        directory = fs.open_dir(inode=inode)
    except Exception as e:
        return [{"error": str(e), "path": path, "inode": inode}]
    for entry in directory:
        name_bytes = entry.info.name.name
        if not name_bytes:
            continue
        name = name_bytes.decode("utf-8", errors="replace")
        if name in (".", ".."):
            continue
        name_deleted = entry.info.name.type == 1
        meta = entry.info.meta
        rec = {
            "path": f"{path.rstrip('/')}/{name}",
            "name": name,
            "deleted": name_deleted,
            "inode": meta.addr if meta else None,
            "size": meta.size if meta else 0,
            "type": meta.type if meta else None,
            "mtime_tsk": ts_to_str(meta.mtime) if meta else "",
            "atime_tsk": ts_to_str(meta.atime) if meta else "",
        }
        entries.append(rec)
        if meta and meta.type == 2 and not name_deleted:
            entries.extend(walk_inode(fs, meta.addr, rec["path"], depth + 1, max_depth))
    return entries


def read_volume_label():
    with open(IMAGE, "rb") as f:
        f.seek(FAT_OFFSET)
        boot = f.read(512)
    label = boot[0x47:0x52].decode("ascii", errors="replace").strip()
    oem = boot[0x03:0x0B].decode("ascii", errors="replace")
    bps = struct.unpack_from("<H", boot, 0x0B)[0]
    spc = boot[0x0D]
    media = boot[0x15]
    total_sectors = struct.unpack_from("<I", boot, 0x20)[0]
    return {
        "volume_label_boot_sector": label,
        "oem_id": oem,
        "bytes_per_sector": bps,
        "sectors_per_cluster": spc,
        "media_descriptor": hex(media),
        "total_sectors": total_sectors,
        "partition_offset_bytes": FAT_OFFSET,
    }


def scan_fat_filenames(max_bytes=200_000_000):
    """Find 8.3 and long filename patterns in image."""
    patterns = [
        b"winter_whether", b"winter_storm", b"diary_#", b"my_favorite",
        b"new_years", b"super_bowl", b"my_friends", b"my_smartphone",
        b"a_gift_from", b"landscape", b"Secret Project", b"PROPOSAL",
        b"PROGRESS", b"DESIGN", b"pricing", b"technical review",
    ]
    hits = []
    with open(IMAGE, "rb") as f:
        data = f.read(max_bytes)
    for pat in patterns:
        idx = 0
        while True:
            pos = data.find(pat, idx)
            if pos == -1:
                break
            ctx = data[max(0, pos - 20):pos + len(pat) + 60]
            hits.append({
                "pattern": pat.decode("utf-8", errors="replace"),
                "offset": pos,
                "context": ctx.decode("utf-8", errors="replace"),
            })
            idx = pos + 1
    return hits


def main():
    vol = read_volume_label()
    img = pytsk3.Img_Info(IMAGE)
    fs = pytsk3.FS_Info(img, offset=FAT_OFFSET)

    root_inode = fs.info.root_inum
    all_entries = walk_inode(fs, root_inode)

    active = [e for e in all_entries if not e.get("deleted") and "error" not in e]
    deleted = [e for e in all_entries if e.get("deleted")]
    errors = [e for e in all_entries if "error" in e]

    filename_hits = scan_fat_filenames()

    report = {
        "volume_info": vol,
        "fs_type": fs.info.ftype,
        "root_inode": root_inode,
        "active_entry_count": len(active),
        "deleted_entry_count": len(deleted),
        "active_entries": active,
        "deleted_entries": deleted,
        "errors": errors,
        "filename_scan_hits": filename_hits,
    }

    reports_dir = OUT / "Reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    with open(reports_dir / "fat32_recovery.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    # Deleted files report
    del_path = OUT / "Deleted_Files" / "recovered_deleted_entries.txt"
    with open(del_path, "w", encoding="utf-8") as f:
        f.write("FAT32 DELETED DIRECTORY ENTRY RECOVERY - RM#2\n")
        f.write("=" * 60 + "\n\n")
        f.write(f"Volume Label (boot sector): {vol['volume_label_boot_sector']}\n")
        f.write(f"Filesystem offset: {FAT_OFFSET} bytes\n\n")
        f.write("ACTIVE FILE SYSTEM ENTRIES\n")
        f.write("-" * 60 + "\n")
        if active:
            for e in active:
                f.write(f"{e['path']} | Size: {e['size']} | MTime: {e['mtime_tsk']}\n")
        else:
            f.write("(No active user files - consistent with post quick-format state)\n")
        f.write("\nDELETED DIRECTORY ENTRIES (metadata recovery)\n")
        f.write("-" * 60 + "\n")
        if deleted:
            for e in deleted:
                f.write(f"{e['path']} | Size: {e['size']} | MTime: {e['mtime_tsk']}\n")
        else:
            f.write("No deleted entries recovered via inode walk.\n")
        f.write("\nFILENAME RESIDUAL SCAN (unallocated/cluster content)\n")
        f.write("-" * 60 + "\n")
        seen = set()
        for h in filename_hits:
            key = (h["pattern"], h["context"][:80])
            if key in seen:
                continue
            seen.add(key)
            f.write(f"[{h['pattern']}] offset {h['offset']}: {h['context'][:100]}\n")

    # File metadata export
    meta_path = OUT / "File_Metadata" / "filesystem_metadata.txt"
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    with open(meta_path, "w", encoding="utf-8") as f:
        f.write("FILE METADATA - RM#2 USB (FAT32)\n")
        f.write("=" * 60 + "\n")
        f.write(json.dumps(vol, indent=2) + "\n\n")
        for e in active + deleted:
            f.write(f"Path: {e['path']}\n")
            f.write(f"  Deleted: {e.get('deleted', False)}\n")
            f.write(f"  Size: {e['size']} bytes\n")
            f.write(f"  Inode: {e.get('inode')}\n")
            f.write(f"  MTime (TSK): {e.get('mtime_tsk')}\n")
            f.write(f"  ATime (TSK): {e.get('atime_tsk')}\n\n")

    print(f"Volume label: {vol['volume_label_boot_sector']}")
    print(f"Active entries: {len(active)}")
    print(f"Deleted entries: {len(deleted)}")
    print(f"Filename scan hits: {len(filename_hits)}")


if __name__ == "__main__":
    main()
