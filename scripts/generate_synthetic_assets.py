"""Generates synthetic watermarked ID PNG images and SOC 2 Type II PDFs for local demos."""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas


def generate_sample_id_png(output_path: Path, fields: dict[str, str]) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    img = Image.new("RGB", (640, 380), color=(235, 241, 248))
    draw = ImageDraw.Draw(img)
    draw.rectangle([(12, 12), (628, 368)], outline=(30, 64, 175), width=4)
    draw.rectangle([(12, 12), (628, 64)], fill=(30, 64, 175))
    draw.text((28, 28), "SYNTHETIC SAMPLE ID DOCUMENT — NOT REAL", fill=(255, 255, 255))
    y = 95
    for k, v in fields.items():
        draw.text((34, y), f"{k.upper()}: {v}", fill=(15, 23, 42))
        y += 42
    draw.text((34, 330), "WATERMARK: FOR LOCAL REFERENCE TESTING ONLY", fill=(185, 28, 28))
    img.save(output_path)
    return output_path


def generate_sample_soc2_pdf(output_path: Path, vendor_name: str, pages: list[list[tuple[str, str]]]) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    c = canvas.Canvas(str(output_path), pagesize=letter)
    width, height = letter
    for page_idx, items in enumerate(pages, start=1):
        c.setFont("Helvetica-Bold", 13)
        c.drawString(50, height - 50, f"SYNTHETIC SOC 2 Type II Report — {vendor_name} (Page {page_idx})")
        c.setFont("Helvetica", 10)
        y = height - 88
        for section, body in items:
            c.setFont("Helvetica-Bold", 11)
            c.drawString(50, y, section)
            y -= 18
            c.setFont("Helvetica", 10)
            c.drawString(60, y, body[:100])
            if len(body) > 100:
                y -= 14
                c.drawString(60, y, body[100:200])
            y -= 28
        c.setFont("Helvetica-Oblique", 8)
        c.drawString(50, 30, "SYNTHETIC TEST FIXTURE — NOT A REAL AUDITOR REPORT")
        c.showPage()
    c.save()
    return output_path


def generate_all(root: Path | None = None) -> None:
    base = root or Path.cwd()
    kyc_dir = base / "data" / "kyc_samples"
    generate_sample_id_png(
        kyc_dir / "sample_sg_nric.png",
        {
            "id_type": "NRIC",
            "full_name": "Mei Ling Tan",
            "id_number": "S1234567A",
            "date_of_birth": "1991-04-14",
            "expiry_date": "2031-04-14",
            "nationality": "SG",
        },
    )
    generate_sample_id_png(
        kyc_dir / "sample_my_mykad.png",
        {
            "id_type": "MYKAD",
            "full_name": "Dato Farid Halim",
            "id_number": "681122-14-5678",
            "date_of_birth": "1968-11-22",
            "expiry_date": "2030-11-22",
            "nationality": "MY",
        },
    )

    soc2_dir = base / "data" / "soc2_samples"
    generate_sample_soc2_pdf(
        soc2_dir / "cloudpay_soc2_type2.pdf",
        "CloudPay Asia Pte Ltd (Synthetic)",
        [
            [
                ("Section 1 — Independent Auditor Opinion", "Unqualified opinion for period 2026-01-01 to 2026-12-31 across security and availability."),
                ("Section 2 — Subservice Organization Carve-Out", "Cloud hosting data center physical controls are carved out using the carve-out method; CUECs documented."),
            ],
            [
                ("Section 3 — Logical Access CC6.1", "Exception noted: 3 of 25 terminated contractor accounts were not revoked within 24 hours."),
                ("Section 4 — Change Management CC8.1", "All sampled production deployments had peer review and CAB approval tickets."),
            ],
            [
                ("Section 5 — Encryption & Key Management CC6.6", "Missing control: legacy staging archive bucket is not encrypted with rotating CMK keys."),
                ("Section 6 — Logging & Monitoring CC7.2", "Centralized SIEM logging active with 365-day retention and anomaly alerts."),
            ],
        ],
    )


if __name__ == "__main__":
    generate_all()
