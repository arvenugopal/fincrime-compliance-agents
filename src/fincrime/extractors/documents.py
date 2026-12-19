"""Document extractors: Amazon Textract (AWS default), Document AI (GCP option), and SOC 2 PDF parser."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from pypdf import PdfReader


class TextractExtractor:
    """Amazon Textract adapter with deterministic local mock fallback."""

    name = "amazon-textract"

    def __init__(self, *, mode: str = "local", region: str = "ap-southeast-1") -> None:
        self.mode = mode
        self.region = region

    def extract_id_fields(
        self,
        *,
        image_path: str | None = None,
        fallback_fields: dict[str, str] | None = None,
    ) -> tuple[dict[str, str], str]:
        if (
            self.mode == "bedrock"
            and image_path
            and Path(image_path).exists()
            and os.environ.get("AWS_ACCESS_KEY_ID")
        ):
            import boto3

            client = boto3.client("textract", region_name=self.region)
            img_bytes = Path(image_path).read_bytes()
            resp = client.analyze_id(DocumentPages=[{"Bytes": img_bytes}])
            parsed: dict[str, str] = {}
            for doc in resp.get("IdentityDocuments", []):
                for field in doc.get("IdentityDocumentFields", []):
                    key = str(field.get("Type", {}).get("Text", "")).lower()
                    val = str(field.get("ValueDetection", {}).get("Text", "")).strip()
                    if key and val:
                        parsed[key] = val
            return parsed, "amazon-textract-live"

        # Deterministic local fallback using provided OCR fixture metadata.
        return dict(fallback_fields or {}), "amazon-textract-mock"


class DocumentAIExtractor:
    """GCP Document AI option matching TextractExtractor's interface."""

    name = "gcp-document-ai"

    def __init__(
        self, project_id: str = "", location: str = "asia-southeast1", processor_id: str = ""
    ) -> None:
        self.project_id = project_id
        self.location = location
        self.processor_id = processor_id

    def extract_id_fields(
        self,
        *,
        image_path: str | None = None,
        fallback_fields: dict[str, str] | None = None,
    ) -> tuple[dict[str, str], str]:
        if self.project_id and self.processor_id and image_path and Path(image_path).exists():
            # Optional live google-cloud-documentai SDK integration point.
            return dict(fallback_fields or {}), "gcp-document-ai-configured"
        return dict(fallback_fields or {}), "gcp-document-ai-mock"


def parse_soc2_pdf(pdf_path: Path) -> list[dict[str, Any]]:
    """Extracts page- and section-tagged text blocks from a SOC 2 Type II PDF."""
    reader = PdfReader(str(pdf_path))
    sections: list[dict[str, Any]] = []
    sec_re = re.compile(
        r"^(Section\s+\d+[^:\n]*|CC\d+\.\d+[^:\n]*|A\d+\.\d+[^:\n]*)", re.IGNORECASE
    )
    for page_num, page in enumerate(reader.pages, start=1):
        text = page.extract_text() or ""
        current_section = f"Page {page_num}"
        buf: list[str] = []
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if sec_re.match(stripped):
                if buf:
                    sections.append(
                        {"page": page_num, "section": current_section, "text": " ".join(buf)}
                    )
                    buf = []
                current_section = stripped[:80]
            else:
                buf.append(stripped)
        if buf:
            sections.append({"page": page_num, "section": current_section, "text": " ".join(buf)})
    return sections
