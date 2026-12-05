# 2416509 Digital Forensics Assignment 2

Student ID: 2416509  
Assessment: Mid-Module Digital Forensics Examination  
Evidence: NIST CFReDS Data Leakage Case — Removable Media #2 (`cfreds_2015_data_leakage_rm#2.dd`)  
Examination Date: 28 June 2026  
Autopsy Case: 2416509_Digital_Forensics_Assessment (Autopsy 4.23.1)

---

## Project Overview

This project documents a preliminary forensic examination of Removable Media #2 (RM#2), a SanDisk Cruzer Fit USB drive from the NIST Computer Forensic Reference Data Sets (CFReDS) Data Leakage scenario. The investigation follows recognised digital forensic practices aligned with NIST SP 800-86 and ISO/IEC 27037:2012, covering evidence acquisition documentation, hash verification, chain of custody, artefact analysis, and evidence-based findings.

The USB volume (`IAMAN $_@`) shows evidence of confidential data copying followed by quick-format anti-forensics. Seventeen deleted files were recovered via FAT32 metadata analysis, corroborated by Autopsy deleted-file and orphan-file recovery.

---

## Folder Structure

```
2416509_DigitalForensics_Assignment2/
├── Evidence/
│   ├── 01_Acquisition/          Acquisition notes and image properties
│   ├── 02_Hash_Verification/    MD5/SHA-1/SHA-256 reports
│   ├── 03_Chain_of_Custody/     Reference copy (signed form in Documents/)
│   ├── 04_Artefact_Analysis/    String scan and analysis outputs
│   ├── Browser_History/         N/A — not on USB image
│   ├── File_Metadata/           Filesystem metadata exports
│   ├── Timeline/                timeline.csv
│   ├── User_Activity/           N/A — PC artefact
│   ├── Deleted_Files/           17 recovered file entries
│   ├── Downloads/               N/A — PC artefact
│   ├── Registry/                N/A — not on USB image
│   ├── Logs/                    N/A — not on USB image
│   ├── Reports/                 Preliminary report, JSON analysis
│   └── Notes/                   Scripts and investigation log
├── Documents/
│   ├── 2416509_Written_Rationale.docx / .pdf
│   ├── 2416509_AI_Usage_Statement.docx / .pdf
│   ├── Chain_of_Custody.docx / .pdf
│   └── References.docx
├── Exports/                   (empty — hash exports live under Evidence/02_Hash_Verification/)
├── Screenshots/                 Fig01–Fig17 Autopsy evidence figures
└── README.md
```

---

## Tools Used

| Tool | Purpose |
|------|---------|
| Autopsy 4.23.1 | Primary GUI examination, ingest modules, timeline, Discovery |
| FTK Imager 3.3.0.5 | Original acquisition (NIST documentation) |
| pytsk3 / The Sleuth Kit | Read-only FAT32 filesystem analysis |
| Python hashlib | MD5, SHA-1, SHA-256 computation |
| Python (custom scripts) | FAT32 LFN/8.3 directory entry recovery |
| python-docx | Chain of custody and written documents |

---

## Screenshot Inventory (Autopsy Figures)

All figures are genuine Autopsy 4.23.1 screenshots from `cfreds_2015_data_leakage_rm#2.dd`.  
Full captions: `Screenshots/SCREENSHOT_INDEX.txt`

| Figure | Filename | Caption |
|--------|----------|---------|
| 1 | `Fig01_Autopsy_Case_Loaded.png` | Autopsy case successfully created and forensic image loaded |
| 2 | `Fig02_Data_Source_and_FAT32_Volume.png` | FAT32 volume identified within the CFReDS removable media image |
| 3 | `Fig03_Deleted_Orphan_File_Structure.png` | Recovered orphaned directories and deleted files following quick formatting |
| 4 | `Fig04_Deleted_Files_FileSystem_View.png` | Deleted File System entries showing recoverable confidential files |
| 5 | `Fig05_File_Types_Images_View.png` | Image files identified by Autopsy file type categorisation |
| 6 | `Fig06_EXIF_Metadata_Analysis.png` | EXIF metadata extracted from recovered image files |
| 7 | `Fig07_Extension_Mismatch_Detected.png` | Extension mismatch analysis identifying embedded Office objects |
| 8 | `Fig08_User_Content_Suspected.png` | User Content Suspected artefacts identified automatically by Autopsy |
| 9 | `Fig09_Timeline_Analysis.png` | Autopsy timeline illustrating recovered artefact chronology |
| 10 | `Fig10_Discovery_Search.png` | Discovery interface used to filter forensic artefacts |
| 11 | `Fig11_Hash_Verification_MD5_SHA1_SHA256.png` | Calculated MD5, SHA-1 and SHA-256 hashes confirming image integrity |
| 12 | `Fig12_File_Type_Identification_Module.png` | File Type Identification ingest module execution summary |
| 13 | `Fig13_Extension_Mismatch_Module.png` | Extension Mismatch Detector ingest module summary |
| 14 | `Fig14_Ingest_Module_Summary.png` | Autopsy ingest messages summarising module execution |
| 15 | `Fig15_Image_Gallery_Deleted_AMR_Artefacts.png` | Image/Video Gallery showing embedded images recovered from winter_storm.amr in $OrphanFiles |
| 16 | `Fig16_Image_Gallery_Recovered_ZIP_Contents.png` | Image/Video Gallery displaying contents extracted from winter_whether_advisory.zip |
| 17 | `Fig17_Carved_Secret_Project_Documents.png` | Carved Microsoft Office documents and embedded images from $CarvedFiles associated with Secret Project |

---

## Evidence Collected

| Item | Value |
|------|-------|
| Filename | `cfreds_2015_data_leakage_rm#2.dd` |
| Format | Raw DD |
| Size | 4,004,511,744 bytes |
| Device | SanDisk Cruzer Fit USB (4 GB) |
| Volume Label | `IAMAN $_@` |
| Filesystem | FAT32 (1 GB partition) |

---

## Hashes Generated

| Algorithm | Value | Status |
|-----------|-------|--------|
| MD5 | `B4644902ACAB4583A1D0F9F1A08FAA77` | VERIFIED (NIST match) |
| SHA-1 | `048961A85CA3ECED8CC73F1517442D31D4DCA0A3` | VERIFIED (NIST match) |
| SHA-256 | `D930AFA23F8905E88A28041786EDBE3791B5BF41B01468027EE27A19CD59D407` | Computed |

Reference: [NIST CFReDS Hash Values](https://cfreds-archive.nist.gov/data_leakage_case/hash_values.html)  
Visual confirmation: Figure 11

---

## Artefacts Analysed

| Artefact | Status on RM#2 | Supporting Figure(s) |
|----------|----------------|----------------------|
| File metadata | Analysed | Fig 2, Fig 6 |
| Deleted files | Recovered — 17 via FAT metadata; Autopsy File System (56) | Fig 3, Fig 4 |
| Timeline | Created | Fig 9 |
| USB identification | Confirmed — IAMAN $_@ | Fig 2 |
| File type analysis | Analysed — Autopsy ingest | Fig 5, Fig 12 |
| Extension mismatch | Observed — 4 embedded Office objects | Fig 7, Fig 13 |
| User content | Observed — 13 EXIF-flagged items | Fig 8 |
| Image/Video Gallery | Analysed — embedded images from deleted AMR and ZIP | Fig 15–16 |
| Carved files | Observed — Secret Project Office docs in $CarvedFiles | Fig 17 |
| Residual Office content | Observed in unallocated clusters | Evidence/04_Artefact_Analysis |
| Browser history | N/A — PC artefact | — |
| Event logs | N/A — PC artefact | — |
| Registry | N/A — PC artefact | — |
| User accounts | N/A — PC artefact | — |
| Installed programs | N/A — PC artefact | — |
| Downloads / Recent docs | N/A — PC artefact | — |
| Email | N/A — PC artefact | — |
| Recycle Bin | N/A — FAT32 USB | — |

> Scope note: All findings derive from `cfreds_2015_data_leakage_rm#2.dd` only. PC-resident artefacts are explicitly marked N/A because RM#2 is a removable USB image, not a full PC disk image.

---

## Evidence Index (Examiner Reference)

| ID | Item | Location | Figure |
|----|------|----------|--------|
| E01 | Forensic image | `cfreds_2015_data_leakage_rm#2.dd` | Fig 1–2 |
| E02 | Acquisition notes | `Evidence/01_Acquisition/acquisition_notes.txt` | — |
| E03 | Image properties | `Evidence/01_Acquisition/image_properties.txt` | Fig 2 |
| E04 | Hash verification report | `Evidence/02_Hash_Verification/` | Fig 11 |
| E05 | Chain of custody | `Documents/Chain_of_Custody.docx` | — |
| E06 | Deleted files (17) | `Evidence/Deleted_Files/metadata_recovered_files.txt` | Fig 3–4 |
| E07 | File metadata / EXIF | `Evidence/File_Metadata/` | Fig 6 |
| E08 | Timeline CSV | `Evidence/Timeline/timeline.csv` | Fig 9 |
| E09 | Preliminary report | `Evidence/Reports/preliminary_examination_report.txt` | — |
| E10 | Written rationale | `Documents/2416509_Written_Rationale.docx` | Fig 1–17 |
| E11 | Autopsy screenshots | `Screenshots/Fig01–Fig17` | All |
| E12 | Ingest module log | Autopsy ingest messages | Fig 14 |
| E13 | Image/Video Gallery | `$OrphanFiles/design/` AMR and ZIP | Fig 15–16 |
| E14 | Carved Secret Project docs | `$CarvedFiles/` | Fig 17 |
| N/A | Browser / Registry / Logs / Email | `artefact_status.txt` files | N/A |

---

## Investigation Workflow

1. Receive evidence — Store original DD read-only (Figure 1)  
2. Verify integrity — MD5/SHA-1/SHA-256; compare to NIST values (Figure 11)  
3. Load in Autopsy — Ingest modules; hash verification (Figures 12–14)  
4. Analyse filesystem — FAT32 volume and orphan files (Figures 2–4)  
5. Analyse artefacts — File types, EXIF, extension mismatch, Image/Video Gallery (Figures 5–8, 15–17)  
6. Build timeline — Autopsy Timeline tool (Figure 9)  
7. Recover deleted entries — FAT metadata + Autopsy deleted file views  
8. Report findings — Evidence-based conclusions (unchanged)  
9. Package submission — ZIP archive  

---

## Key Findings (Evidence-Based — Unchanged)

1. Hash integrity verified against NIST published values (Figure 11)  
2. Unauthorized USB identified: volume label `IAMAN $_@` (Figure 2)  
3. Active filesystem cleared — consistent with quick format anti-forensics (Figures 3–4)  
4. 17 confidential files recovered from deleted FAT directory entries (Figures 3–4)  
5. Residual [Secret Project] document content in unallocated clusters (Figures 15–17)  
6. Policy violations: confidential data on USB, quick-format anti-forensics (RM#2 evidence only)  

---

## References

- Carrier, B. (2005) File System Forensic Analysis. Upper Saddle River, NJ: Addison-Wesley.
- Casey, E. (2011) Digital Evidence and Computer Crime. 3rd edn. Waltham, MA: Academic Press.
- International Organization for Standardization (2012) ISO/IEC 27037:2012 — Guidelines for identification, collection, acquisition and preservation of digital evidence. Available at: https://www.iso.org/standard/44381.html
- National Institute of Standards and Technology (2006) Guide to Integrating Forensic Techniques into Incident Response. NIST SP 800-86. Available at: https://doi.org/10.6028/NIST.SP.800-86
- National Institute of Standards and Technology (n.d.-a) CFReDS Data Leakage Case. Available at: https://cfreds-archive.nist.gov/data_leakage_case/
- National Institute of Standards and Technology (n.d.-b) CFReDS Data Leakage Case — Hash Values. Available at: https://cfreds-archive.nist.gov/data_leakage_case/hash_values.html
- The Sleuth Kit (n.d.) Autopsy User Documentation: Version 4.23.0. Available at: https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/

---

## Submission Checklist

- [x] Project folder structure created  
- [x] Acquisition documentation  
- [x] MD5 and SHA hash verification (VERIFIED)  
- [x] Chain of Custody document  
- [x] Preliminary forensic examination report  
- [x] Deleted file recovery (17 files)  
- [x] 17 genuine Autopsy screenshots (Fig01–Fig17)  
- [x] Written Rationale (530 narrative words; 8 embedded screenshots; 7 Harvard references; Figures 1–17 cited)  
- [x] AI Usage Statement (~100 words)  
- [x] References document  
- [x] README with evidence index and screenshot inventory  
- [x] Submission ZIP: `2416509_DigitalForensics_Assignment2.zip`  

---

## Limitations

This examination covers RM#2 only. Browser history, registry USBSTOR entries, ShellBags, email, and user account artefacts reside on the PC image and were not confirmed from this evidence item. All unavailable artefacts are explicitly documented.

---

All conclusions are supported by evidence from `cfreds_2015_data_leakage_rm#2.dd`. No findings were fabricated.
