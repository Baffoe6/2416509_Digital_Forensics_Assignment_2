#!/usr/bin/env python3
"""Generate Word documents for Digital Forensics Assignment 2."""
from pathlib import Path
from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches, Pt

DOCS = Path(r"c:\Users\BAFFO\Downloads\Digital Forensics\MID_MODULE_ASSIGNMENT\2416509_DigitalForensics_Assignment2\Documents")
SCREENSHOTS = DOCS.parent / "Screenshots"
EXAMINER = "2416509 (Student Examiner)"
IMAGE_NAME = "cfreds_2015_data_leakage_rm#2.dd"
MD5 = "B4644902ACAB4583A1D0F9F1A08FAA77"
SHA1 = "048961A85CA3ECED8CC73F1517442D31D4DCA0A3"
SHA256 = "D930AFA23F8905E88A28041786EDBE3791B5BF41B01468027EE27A19CD59D407"


def add_heading(doc, text, level=1):
    doc.add_heading(text, level=level)


def add_para(doc, text, bold=False):
    p = doc.add_paragraph()
    run = p.add_run(text)
    run.bold = bold
    run.font.size = Pt(11)
    return p


def add_figure(doc, filename, caption):
    """Insert a centred evidential screenshot and its caption."""
    image_path = SCREENSHOTS / filename
    if not image_path.exists():
        raise FileNotFoundError(f"Missing screenshot: {image_path}")

    picture = doc.add_picture(str(image_path), width=Inches(6.2))
    picture.alignment = WD_ALIGN_PARAGRAPH.CENTER
    caption_para = doc.add_paragraph()
    caption_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    caption_run = caption_para.add_run(caption)
    caption_run.italic = True
    caption_run.font.size = Pt(9)


def create_chain_of_custody():
    doc = Document()
    add_heading(doc, "Chain of Custody Form", 0)
    add_para(doc, "Digital Forensics Assessment — Case 2416509-DF-A2")
    doc.add_paragraph()

    fields = [
        ("Evidence ID", "RM2-2015-001"),
        ("Case Number", "2416509-DF-A2"),
        ("Examiner Name", EXAMINER),
        ("Date of Examination", "28 June 2026"),
        ("Time of Examination", "08:00 – 12:00 UTC"),
        ("Image Name", IMAGE_NAME),
        ("Device Description", "SanDisk Cruzer Fit USB flash drive (4 GB, 1 GB FAT32 partition). NIST CFReDS Data Leakage Case — Removable Media #2. Volume label observed on image: IAMAN $_@."),
        ("Image Format", "Raw DD (single forensic image)"),
        ("Imaging Software", "FTK Imager 3.3.0.5 (Tableau USB Bridge T8-R2 write-blocker, per NIST documentation)"),
        ("MD5 Hash", f"{MD5} — VERIFIED"),
        ("SHA-1 Hash", f"{SHA1} — VERIFIED"),
        ("SHA-256 Hash", SHA256),
        ("Storage Location", r"c:\Users\BAFFO\Downloads\Digital Forensics\MID_MODULE_ASSIGNMENT\2416509_DigitalForensics_Assignment2\Evidence\01_Acquisition\ (read-only working copy)"),
        ("Original Evidence Source", "NIST CFReDS Data Leakage Case repository"),
    ]
    for label, value in fields:
        p = doc.add_paragraph()
        p.add_run(f"{label}: ").bold = True
        p.add_run(value)

    add_heading(doc, "Transfer History", 2)
    table = doc.add_table(rows=1, cols=4)
    hdr = table.rows[0].cells
    for i, h in enumerate(["Date", "Action", "Released By", "Received By"]):
        hdr[i].text = h
    for row in [
        ("2026-06-28", "Evidence received for assessment", "NIST CFReDS dataset", EXAMINER),
        ("2026-06-28", "Hash verification completed — MATCH", EXAMINER, "Analysis environment (read-only)"),
        ("2026-06-28", "Forensic examination completed", EXAMINER, "Submission package"),
    ]:
        cells = table.add_row().cells
        for i, val in enumerate(row):
            cells[i].text = val

    add_heading(doc, "Signature", 2)
    add_para(doc, "Examiner Signature: _____________________________  Date: ______________")

    add_heading(doc, "Remarks", 2)
    add_para(doc, "Evidence integrity verified via MD5 and SHA-1 against NIST published values before examination. Analysis of cfreds_2015_data_leakage_rm#2.dd was read-only using pytsk3 and Python forensic scripts. No modifications were made to the evidence file.")

    doc.save(DOCS / "Chain_of_Custody.docx")


def create_rationale():
    doc = Document()
    add_heading(doc, "Written Rationale", 0)
    add_para(doc, f"Examiner: {EXAMINER} | Digital Forensics Mid-Module Assessment")
    doc.add_paragraph()

    sections = [
        ("Introduction", """This examination concerns Removable Media #2 (RM#2) from the NIST CFReDS Data Leakage Case, imaged as cfreds_2015_data_leakage_rm#2.dd—a SanDisk Cruzer Fit USB drive. This report documents methodology applied exclusively to this image and presents evidence-based findings from RM#2 (Figures 1–2)."""),
        ("Methodology", """The investigation followed NIST SP 800-86 (NIST, 2006), ISO/IEC 27037:2012 (ISO, 2012), and established forensic principles (Carrier, 2005; Casey, 2011). The read-only workflow combined hash verification, Autopsy 4.23.1 ingest (Figures 10, 14), pytsk3 FAT32 analysis, deleted-entry recovery and residual-content scanning (The Sleuth Kit, n.d.)."""),
        ("Evidence Preservation", """The DD image was preserved without modification. Chain of custody was maintained from receipt to reporting. Hashes were computed before parsing to confirm the working copy matched NIST reference values."""),
        ("Acquisition Process", """Per NIST documentation, the image was acquired with FTK Imager 3.3.0.5 and a hardware write-blocker (raw DD; 512 bytes/sector; 7,821,312 sectors; 4,004,511,744 bytes). One FAT32 partition begins at byte offset 65536 (Figures 1–2)."""),
        ("Hash Verification", """MD5: B4644902ACAB4583A1D0F9F1A08FAA77 — VERIFIED. SHA-1: 048961A85CA3ECED8CC73F1517442D31D4DCA0A3 — VERIFIED. SHA-256: D930AFA23F8905E88A28041786EDBE3791B5BF41B01468027EE27A19CD59D407 (computed). Integrity was confirmed against the published CFReDS values before analysis (NIST, n.d.-b; Figure 11)."""),
        ("Artefact Analysis", """The active filesystem contains only system structures and volume label IAMAN $_@ (MTime 2015-03-24 15:02:36 UTC), consistent with quick format. Seventeen deleted FAT directory entries were recovered with filenames and sizes (Figures 3–4). Autopsy file type, EXIF metadata, extension mismatch, and user content analysis supported recovery (Figures 5–8, 12–13). Discovery filtering and Image/Video Gallery views corroborated recovered content (Figures 10, 15–17). Residual Office metadata in unallocated clusters references [Secret Project] documents. A timeline of recovered artefacts was reviewed (Figure 9). Browser history, registry, event logs, email, and user accounts were not present on this USB image."""),
        ("Findings", """RM#2 bears volume label IAMAN $_@ and shows confidential data copying followed by anti-forensics (Figures 3–4). Seventeen files were recovered via FAT metadata, including winter_storm.amr (14,547,968 bytes) and winter_whether_advisory.zip (16,381,123 bytes). Residual [Secret Project] content persisted after the active directory was cleared. Image/Video Gallery analysis recovered embedded images from winter_storm.amr in $OrphanFiles (Figure 15) and from winter_whether_advisory.zip (Figure 16), confirming technical document content. Carved Office documents in $CarvedFiles, including secret_project_technical_review_3.doc (Figure 17), corroborate [Secret Project] material on removable media."""),
        ("Policy Violations", """Supported solely by RM#2 evidence: (1) confidential project files stored on removable USB media (17 recovered files); (2) non-standard volume label IAMAN $_@; (3) anti-forensics through quick format, indicated by an empty active user directory with recoverable deleted metadata and residual file content."""),
        ("Reliability of Evidence", """Findings are supported by verified hashes (Figure 11), pytsk3 filesystem analysis, Autopsy ingest results (Figure 14), Gallery and carved-file analysis (Figures 15–17), parsed FAT entries at documented image offsets, and corroborating residual Office metadata. PC-resident artefacts were excluded where not observed on RM#2."""),
        ("Limitations", """RM#2 is a USB volume only; browser history, registry, event logs, email, and user accounts require the PC image. Quick format removed active entries; recovery relied on residual metadata in unallocated clusters. Long filenames were reconstructed from LFN fragments and 8.3 aliases. Residual Office strings corroborate content but do not replace directory metadata records."""),
        ("Conclusion", """Hash-verified examination of cfreds_2015_data_leakage_rm#2.dd demonstrates confidential data on removable media and anti-forensic quick formatting. Volume label IAMAN $_@, seventeen recovered files with documented sizes, and residual [Secret Project] content provide an evidence-based basis for policy breach findings within the scope of this USB image."""),
    ]
    figures = {
        "Introduction": [
            ("Fig01_Autopsy_Case_Loaded.png", "Figure 1. Autopsy case successfully created and the RM#2 forensic image loaded."),
        ],
        "Acquisition Process": [
            ("Fig02_Data_Source_and_FAT32_Volume.png", "Figure 2. CFReDS image data source and identified FAT32 volume."),
        ],
        "Hash Verification": [
            ("Fig11_Hash_Verification_MD5_SHA1_SHA256.png", "Figure 11. MD5, SHA-1 and SHA-256 values used to verify evidence integrity."),
        ],
        "Artefact Analysis": [
            ("Fig03_Deleted_Orphan_File_Structure.png", "Figure 3. Deleted and orphan-file structure remaining after quick formatting."),
            ("Fig14_Ingest_Module_Summary.png", "Figure 14. Autopsy ingest-module execution summary."),
        ],
        "Findings": [
            ("Fig15_Image_Gallery_Deleted_AMR_Artefacts.png", "Figure 15. Embedded images recovered from winter_storm.amr in $OrphanFiles."),
            ("Fig16_Image_Gallery_Recovered_ZIP_Contents.png", "Figure 16. Recovered winter_whether_advisory.zip contents in Image/Video Gallery."),
            ("Fig17_Carved_Secret_Project_Documents.png", "Figure 17. Carved Office documents associated with Secret Project."),
        ],
    }
    for title, body in sections:
        add_heading(doc, title, 2)
        add_para(doc, body)
        for filename, caption in figures.get(title, []):
            add_figure(doc, filename, caption)

    add_heading(doc, "References", 2)
    for r in [
        "Carrier, B. (2005) File System Forensic Analysis. Upper Saddle River, NJ: Addison-Wesley.",
        "Casey, E. (2011) Digital Evidence and Computer Crime: Forensic Science, Computers, and the Internet. 3rd edn. Waltham, MA: Academic Press.",
        "International Organization for Standardization (2012) ISO/IEC 27037:2012 Information technology — Security techniques — Guidelines for identification, collection, acquisition and preservation of digital evidence. Geneva: ISO. Available at: https://www.iso.org/standard/44381.html (Accessed: 28 June 2026).",
        "National Institute of Standards and Technology (2006) Guide to Integrating Forensic Techniques into Incident Response. Special Publication 800-86. Gaithersburg, MD: U.S. Department of Commerce. Available at: https://doi.org/10.6028/NIST.SP.800-86 (Accessed: 28 June 2026).",
        "National Institute of Standards and Technology (n.d.-a) CFReDS Data Leakage Case. Available at: https://cfreds-archive.nist.gov/data_leakage_case/ (Accessed: 28 June 2026).",
        "National Institute of Standards and Technology (n.d.-b) CFReDS Data Leakage Case — Hash Values. Available at: https://cfreds-archive.nist.gov/data_leakage_case/hash_values.html (Accessed: 28 June 2026).",
        "The Sleuth Kit (n.d.) Autopsy User Documentation: Version 4.23.0. Available at: https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/ (Accessed: 28 June 2026).",
    ]:
        doc.add_paragraph(r, style="List Paragraph")

    doc.save(DOCS / "2416509_Written_Rationale.docx")


def create_ai_statement():
    doc = Document()
    add_heading(doc, "AI Usage Statement", 0)
    add_para(doc, f"Examiner: {EXAMINER}")
    doc.add_paragraph()
    text = (
        "Cursor AI assisted with Python forensic scripting (pytsk3 and FAT32 directory entry parsing), "
        "project folder structure, and drafting document templates including the README and Chain of Custody. "
        "All outputs were independently verified against cfreds_2015_data_leakage_rm#2.dd: MD5 and SHA-1 hashes "
        "matched NIST published values; recovered filenames and file sizes were validated from directory entry "
        "structures at documented image offsets. Artefacts not present on RM#2 were marked N/A. I critically "
        "reviewed AI suggestions, adapted wording to reflect verified results only, and confirm the final "
        "submission represents my own investigation, interpretation, and academic work. No forensic finding "
        "was accepted without independent verification against the RM#2 image."
    )
    add_para(doc, text)
    doc.save(DOCS / "2416509_AI_Usage_Statement.docx")


def create_references():
    doc = Document()
    add_heading(doc, "References", 0)
    refs = [
        "Carrier, B. (2005) File System Forensic Analysis. Upper Saddle River, NJ: Addison-Wesley.",
        "Casey, E. (2011) Digital Evidence and Computer Crime: Forensic Science, Computers, and the Internet. 3rd edn. Waltham, MA: Academic Press.",
        "International Organization for Standardization (2012) ISO/IEC 27037:2012. Information technology — Security techniques — Guidelines for identification, collection, acquisition and preservation of digital evidence. Geneva: ISO. Available at: https://www.iso.org/standard/44381.html (Accessed: 28 June 2026).",
        "National Institute of Standards and Technology (2006) Guide to Integrating Forensic Techniques into Incident Response. Special Publication 800-86. Gaithersburg, MD: U.S. Department of Commerce. Available at: https://doi.org/10.6028/NIST.SP.800-86 (Accessed: 28 June 2026).",
        "National Institute of Standards and Technology (n.d.-a) CFReDS Data Leakage Case. Available at: https://cfreds-archive.nist.gov/data_leakage_case/ (Accessed: 28 June 2026).",
        "National Institute of Standards and Technology (n.d.-b) CFReDS Data Leakage Case — Hash Values. Available at: https://cfreds-archive.nist.gov/data_leakage_case/hash_values.html (Accessed: 28 June 2026).",
        "The Sleuth Kit (n.d.) Autopsy User Documentation: Version 4.23.0. Available at: https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/ (Accessed: 28 June 2026).",
    ]
    for r in refs:
        doc.add_paragraph(r, style="List Paragraph")
    doc.save(DOCS / "References.docx")


if __name__ == "__main__":
    create_chain_of_custody()
    create_rationale()
    create_ai_statement()
    create_references()
    print("Word documents created.")
