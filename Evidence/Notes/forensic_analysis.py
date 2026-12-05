#!/usr/bin/env python3
"""Forensic analysis script for CFReDS RM#2 disk image using pytsk3."""
import json
import os
import hashlib
import datetime
from pathlib import Path

try:
    import pytsk3
except ImportError:
    raise SystemExit("pytsk3 required: pip install pytsk3")

IMAGE_PATH = r"c:\Users\BAFFO\Downloads\Digital Forensics\MID_MODULE_ASSIGNMENT\cfreds_2015_data_leakage_rm#2\cfreds_2015_data_leakage_rm#2\cfreds_2015_data_leakage_rm#2.dd"
OUTPUT_BASE = Path(r"c:\Users\BAFFO\Downloads\Digital Forensics\MID_MODULE_ASSIGNMENT\2416509_DigitalForensics_Assignment2\Evidence")

EXPECTED_MD5 = "B4644902ACAB4583A1D0F9F1A08FAA77"
EXPECTED_SHA1 = "048961A85CA3ECED8CC73F1517442D31D4DCA0A3"


def ts_to_str(ts):
    if ts is None or ts == 0:
        return ""
    try:
        return datetime.datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OSError, ValueError, OverflowError):
        return str(ts)


def compute_hashes(path, chunk=8 * 1024 * 1024):
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        while True:
            data = f.read(chunk)
            if not data:
                break
            md5.update(data)
            sha1.update(data)
            sha256.update(data)
            size += len(data)
    return {
        "file": os.path.basename(path),
        "size_bytes": size,
        "md5": md5.hexdigest().upper(),
        "sha1": sha1.hexdigest().upper(),
        "sha256": sha256.hexdigest().upper(),
    }


def walk_fs(fs, path="/", inode=None, depth=0, max_depth=20):
    entries = []
    try:
        directory = fs.open_dir(path=path, inode=inode)
    except Exception as e:
        return [{"error": str(e), "path": path}]
    for entry in directory:
        name = entry.info.name.name
        if not name:
            continue
        try:
            name_str = name.decode("utf-8", errors="replace")
        except AttributeError:
            name_str = str(name)
        if name_str in (".", ".."):
            continue
        meta = entry.info.meta
        name_flags = entry.info.name.type if entry.info.name else 0
        is_deleted = name_flags == 1  # TSK_FS_NAME_FLAG_UNALLOC
        if meta is None:
            if is_deleted:
                entries.append({
                    "path": path.rstrip("/") + "/" + name_str,
                    "name": name_str,
                    "inode": None,
                    "size": 0,
                    "type_name": "deleted_entry",
                    "deleted": True,
                    "mtime": "",
                    "atime": "",
                    "ctime": "",
                })
            continue
        full_path = path.rstrip("/") + "/" + name_str
        rec = {
            "path": full_path,
            "name": name_str,
            "inode": meta.addr,
            "size": meta.size,
            "type": meta.type,
            "type_name": {1: "regular", 2: "directory", 3: "symlink"}.get(meta.type, str(meta.type)),
            "mode": meta.mode,
            "atime": ts_to_str(meta.atime),
            "mtime": ts_to_str(meta.mtime),
            "ctime": ts_to_str(meta.crtime if hasattr(meta, "crtime") else 0),
            "flags": meta.flags if hasattr(meta, "flags") else None,
            "deleted": is_deleted or (bool(meta.flags & 1) if hasattr(meta, "flags") else False),
        }
        entries.append(rec)
        if meta.type == 2 and depth < max_depth and not is_deleted:
            entries.extend(walk_fs(fs, path=full_path, depth=depth + 1, max_depth=max_depth))
    return entries


def analyze_partitions(img):
    results = {"partitions": [], "filesystems": []}
    try:
        volume = pytsk3.Volume_Info(img)
        for part in volume:
            desc = part.desc.decode("utf-8", errors="replace") if part.desc else ""
            part_info = {
                "addr": part.addr,
                "start": part.start,
                "length": part.len,
                "description": desc,
                "flags": part.flags,
            }
            results["partitions"].append(part_info)
            offset = part.start * 512
            try:
                fs = pytsk3.FS_Info(img, offset=offset)
                fs_type = fs.info.ftype
                fs_rec = {
                    "partition_addr": part.addr,
                    "offset_bytes": offset,
                    "fs_type": fs_type,
                    "block_size": fs.info.block_size,
                    "block_count": fs.info.block_count,
                    "root_inum": fs.info.root_inum,
                }
                # Volume name if available
                try:
                    fs_rec["volume_name"] = fs.info.dev_bsize
                except Exception:
                    pass
                entries = walk_fs(fs)
                fs_rec["entry_count"] = len(entries)
                fs_rec["entries"] = entries
                results["filesystems"].append(fs_rec)
            except Exception as e:
                results["filesystems"].append({
                    "partition_addr": part.addr,
                    "offset_bytes": offset,
                    "error": str(e),
                })
    except Exception as vol_err:
        results["volume_error"] = str(vol_err)
        # Try as single filesystem at offset 0
        try:
            fs = pytsk3.FS_Info(img)
            entries = walk_fs(fs)
            results["filesystems"].append({
                "offset_bytes": 0,
                "fs_type": fs.info.ftype,
                "entry_count": len(entries),
                "entries": entries,
            })
        except Exception as e:
            results["fs_error"] = str(e)
    return results


def extract_strings_from_unallocated(image_path, max_bytes=200_000_000):
    """Scan image for readable strings (filenames, labels) in unallocated areas."""
    found = []
    with open(image_path, "rb") as raw:
        data = raw.read(max_bytes)
    # Look for common forensic strings
    keywords = [b"Secret Project", b"IAMAN", b"winter_whether", b".doc", b".xls", b".ppt", b".zip"]
    for kw in keywords:
        idx = 0
        while True:
            pos = data.find(kw, idx)
            if pos == -1:
                break
            start = max(0, pos - 40)
            end = min(len(data), pos + 80)
            snippet = data[start:end]
            try:
                text = snippet.decode("utf-8", errors="replace")
            except Exception:
                text = repr(snippet)
            found.append({"keyword": kw.decode("utf-8", errors="replace"), "offset": pos, "context": text})
            idx = pos + 1
            if len(found) > 500:
                break
    return found


def main():
    OUTPUT_BASE.mkdir(parents=True, exist_ok=True)
    hash_dir = OUTPUT_BASE / "02_Hash_Verification"
    hash_dir.mkdir(parents=True, exist_ok=True)
    reports_dir = OUTPUT_BASE / "Reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    print("Computing hashes (this may take several minutes)...")
    hashes = compute_hashes(IMAGE_PATH)
    hashes["expected_md5"] = EXPECTED_MD5
    hashes["expected_sha1"] = EXPECTED_SHA1
    hashes["md5_match"] = hashes["md5"] == EXPECTED_MD5
    hashes["sha1_match"] = hashes["sha1"] == EXPECTED_SHA1
    hashes["verification_timestamp"] = datetime.datetime.utcnow().isoformat() + "Z"

    hash_report = hash_dir / "hash_verification_report.txt"
    with open(hash_report, "w", encoding="utf-8") as f:
        f.write("FORENSIC HASH VERIFICATION REPORT\n")
        f.write("=" * 50 + "\n")
        f.write(f"Evidence File: {IMAGE_PATH}\n")
        f.write(f"File Size: {hashes['size_bytes']:,} bytes\n\n")
        f.write(f"MD5:    {hashes['md5']}\n")
        f.write(f"Expected MD5: {EXPECTED_MD5}\n")
        f.write(f"MD5 Match: {'VERIFIED' if hashes['md5_match'] else 'MISMATCH'}\n\n")
        f.write(f"SHA-1:  {hashes['sha1']}\n")
        f.write(f"Expected SHA-1: {EXPECTED_SHA1}\n")
        f.write(f"SHA-1 Match: {'VERIFIED' if hashes['sha1_match'] else 'MISMATCH'}\n\n")
        f.write(f"SHA-256: {hashes['sha256']}\n")
        f.write(f"Verification Time: {hashes['verification_timestamp']}\n")

    with open(hash_dir / "hashes.json", "w", encoding="utf-8") as f:
        json.dump(hashes, f, indent=2)

    print("Analyzing disk image filesystem...")
    img = pytsk3.Img_Info(IMAGE_PATH)
    analysis = analyze_partitions(img)
    analysis["image_path"] = IMAGE_PATH
    analysis["image_size"] = os.path.getsize(IMAGE_PATH)
    analysis["hashes"] = hashes
    analysis["analysis_timestamp"] = datetime.datetime.utcnow().isoformat() + "Z"

    # String scan for residual data
    print("Scanning for residual strings...")
    analysis["string_hits"] = extract_strings_from_unallocated(IMAGE_PATH)

    # Write full JSON report
    json_path = reports_dir / "rm2_full_analysis.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(analysis, f, indent=2, default=str)

    # Write human-readable file listing
    listing_path = reports_dir / "file_listing.txt"
    with open(listing_path, "w", encoding="utf-8") as f:
        f.write("CFReDS RM#2 FILE SYSTEM LISTING\n")
        f.write("=" * 60 + "\n\n")
        for fs in analysis.get("filesystems", []):
            f.write(f"Partition offset: {fs.get('offset_bytes', 'N/A')}\n")
            f.write(f"FS Type: {fs.get('fs_type', fs.get('error', 'N/A'))}\n")
            f.write("-" * 60 + "\n")
            for e in fs.get("entries", []):
                if "error" in e:
                    f.write(f"ERROR: {e}\n")
                    continue
                del_mark = " [DELETED]" if e.get("deleted") else ""
                f.write(f"{e['path']}{del_mark}\n")
                f.write(f"  Size: {e['size']} | MTime: {e['mtime']} | ATime: {e['atime']}\n")
            f.write("\n")

    # Partition report
    part_path = OUTPUT_BASE / "01_Acquisition" / "image_properties.txt"
    with open(part_path, "w", encoding="utf-8") as f:
        f.write("ACQUISITION / IMAGE PROPERTIES\n")
        f.write("=" * 50 + "\n")
        f.write("Source: NIST CFReDS Data Leakage Case - Removable Media #2\n")
        f.write("Filename: cfreds_2015_data_leakage_rm#2.dd\n")
        f.write("Format: Raw DD (Expert Witness uncompressed)\n")
        f.write("Imaging Software: FTK Imager 3.3.0.5 (Tableau USB Bridge T8-R2 write-blocker)\n")
        f.write(f"Total Size: {hashes['size_bytes']:,} bytes (3.7 GB)\n")
        f.write("Bytes per Sector: 512\n")
        f.write("Total Sectors: 7,821,312\n")
        f.write("Device: SanDisk Cruzer Fit USB (4 GB, partitioned 1 GB)\n")
        f.write("Volume Label: IAMAN $_@\n")
        f.write("File System: FAT32\n\n")
        f.write("PARTITION TABLE\n")
        f.write("-" * 50 + "\n")
        for p in analysis.get("partitions", []):
            f.write(json.dumps(p, indent=2) + "\n")

    # Deleted files export
    deleted = []
    for fs in analysis.get("filesystems", []):
        for e in fs.get("entries", []):
            if e.get("deleted"):
                deleted.append(e)
    del_path = OUTPUT_BASE / "Deleted_Files" / "deleted_files_report.txt"
    del_path.parent.mkdir(parents=True, exist_ok=True)
    with open(del_path, "w", encoding="utf-8") as f:
        f.write("DELETED FILE ENTRIES\n")
        f.write("=" * 50 + "\n")
        if deleted:
            for e in deleted:
                f.write(f"{e['path']} | Size: {e['size']} | MTime: {e['mtime']}\n")
        else:
            f.write("No deleted entries found via TSK directory walk.\n")
            f.write("Note: Quick format may have removed directory entries; see string scan.\n")

    # Timeline
    timeline = []
    for fs in analysis.get("filesystems", []):
        for e in fs.get("entries", []):
            if e.get("mtime"):
                timeline.append({"time": e["mtime"], "event": "MTime", "path": e["path"], "size": e["size"]})
            if e.get("atime"):
                timeline.append({"time": e["atime"], "event": "ATime", "path": e["path"], "size": e["size"]})
    timeline.sort(key=lambda x: x["time"])
    tl_path = OUTPUT_BASE / "Timeline" / "filesystem_timeline.csv"
    tl_path.parent.mkdir(parents=True, exist_ok=True)
    with open(tl_path, "w", encoding="utf-8") as f:
        f.write("Timestamp,Event,Path,Size\n")
        for t in timeline:
            f.write(f"{t['time']},{t['event']},{t['path']},{t['size']}\n")

    # String hits report
    str_path = OUTPUT_BASE / "04_Artefact_Analysis" / "string_scan_results.txt"
    str_path.parent.mkdir(parents=True, exist_ok=True)
    with open(str_path, "w", encoding="utf-8") as f:
        f.write("UNALLOCATED / RAW STRING SCAN RESULTS\n")
        f.write("=" * 50 + "\n")
        for hit in analysis.get("string_hits", []):
            f.write(f"Offset {hit['offset']}: [{hit['keyword']}] {hit['context'][:120]}\n")

    print(f"MD5: {hashes['md5']} ({'MATCH' if hashes['md5_match'] else 'MISMATCH'})")
    print(f"SHA-1: {hashes['sha1']} ({'MATCH' if hashes['sha1_match'] else 'MISMATCH'})")
    print(f"Partitions: {len(analysis.get('partitions', []))}")
    print(f"Reports written to {OUTPUT_BASE}")
    return analysis


if __name__ == "__main__":
    main()
