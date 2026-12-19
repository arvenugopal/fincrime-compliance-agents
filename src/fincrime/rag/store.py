"""Permission-aware RAG over regulatory policies and OSCAL control catalogue with mandatory citations."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from fincrime.models import Citation, TenantId

_TOKEN_RE = re.compile(r"[a-zA-Z0-9_.]+")


def _tokens(text: str) -> list[str]:
    return [m.lower() for m in _TOKEN_RE.findall(text) if len(m) >= 2]


def _char_ngrams(text: str, n: int = 3) -> Counter[str]:
    cleaned = re.sub(r"\s+", " ", text.lower()).strip()
    return Counter(cleaned[i : i + n] for i in range(max(0, len(cleaned) - n + 1)))


def _cosine(a: Counter[str], b: Counter[str]) -> float:
    common = set(a) & set(b)
    if not common:
        return 0.0
    dot = sum(a[k] * b[k] for k in common)
    na = math.sqrt(sum(v * v for v in a.values()))
    nb = math.sqrt(sum(v * v for v in b.values()))
    return dot / (na * nb) if na and nb else 0.0


class PermissionAwareRAG:
    """Tenant-filtered hybrid BM25 + semantic retriever enforcing citations on every answer."""

    def __init__(self, policies_dir: Path, oscal_path: Path) -> None:
        self.docs: list[dict[str, Any]] = []
        self._lex_tf: list[Counter[str]] = []
        self._sem_vecs: list[Counter[str]] = []
        self._idf: dict[str, float] = {}
        self._avgdl: float = 1.0
        self.oscal_controls: list[dict[str, Any]] = []
        self._index_policies(policies_dir)
        self._index_oscal(oscal_path)
        self._build_stats()

    def _index_policies(self, policies_dir: Path) -> None:
        for path in sorted(policies_dir.glob("*.md")):
            text = path.read_text(encoding="utf-8")
            tenants = ["sg-bank", "my-bank"]
            if "Tenant Scope:** `sg-bank`" in text and "my-bank" not in text.splitlines()[2]:
                tenants = ["sg-bank"]
            elif "Tenant Scope:** `my-bank`" in text and "sg-bank" not in text.splitlines()[2]:
                tenants = ["my-bank"]

            sections = re.split(r"\n(?=## )", text)
            for idx, sec in enumerate(sections, start=1):
                lines = sec.strip().splitlines()
                if not lines:
                    continue
                heading = lines[0].lstrip("#").strip()
                body = "\n".join(lines[1:]).strip() or heading
                self.docs.append(
                    {
                        "source_id": f"{path.stem}-S{idx}",
                        "source_path": f"data/policies/{path.name}",
                        "section": heading,
                        "tenants": tenants,
                        "content": body,
                    }
                )

    def _index_oscal(self, oscal_path: Path) -> None:
        data = json.loads(oscal_path.read_text(encoding="utf-8"))
        for grp in data.get("catalog", {}).get("groups", []):
            for ctrl in grp.get("controls", []):
                props = {p["name"]: p["value"] for p in ctrl.get("props", [])}
                prose = " ".join(p.get("prose", "") for p in ctrl.get("parts", []))
                record = {
                    "control_id": ctrl["id"],
                    "title": ctrl["title"],
                    "nist_800_53": props.get("nist-mapping", ""),
                    "tsc_mapping": props.get("tsc-mapping", ""),
                    "severity": props.get("severity-if-failed", "MEDIUM"),
                    "statement": prose,
                }
                self.oscal_controls.append(record)
                self.docs.append(
                    {
                        "source_id": ctrl["id"],
                        "source_path": "data/oscal/mas_trm_nist_oscal.json",
                        "section": f"{ctrl['id']} ({record['nist_800_53']})",
                        "tenants": ["sg-bank", "my-bank"],
                        "content": f"{ctrl['title']}: {prose} TSC: {record['tsc_mapping']}",
                    }
                )

    def _build_stats(self) -> None:
        df: Counter[str] = Counter()
        lengths: list[int] = []
        for doc in self.docs:
            text = f"{doc['source_id']} {doc['section']} {doc['content']}"
            toks = _tokens(text)
            tf = Counter(toks)
            self._lex_tf.append(tf)
            self._sem_vecs.append(_char_ngrams(text))
            lengths.append(len(toks))
            for tok in tf:
                df[tok] += 1
        n = len(self.docs)
        self._avgdl = sum(lengths) / n if n else 1.0
        self._idf = {tok: math.log(1.0 + (n - f + 0.5) / (f + 0.5)) for tok, f in df.items()}

    def query(self, question: str, *, tenant_id: TenantId, top_k: int = 3) -> list[Citation]:
        q_toks = _tokens(question)
        q_vec = _char_ngrams(question)
        scored: list[tuple[float, dict[str, Any]]] = []
        for idx, doc in enumerate(self.docs):
            if tenant_id not in doc["tenants"]:
                continue
            tf = self._lex_tf[idx]
            dl = sum(tf.values())
            bm25 = sum(
                self._idf.get(t, 0.0)
                * (
                    (tf[t] * 2.5)
                    / max(tf[t] + 1.5 * (0.25 + 0.75 * dl / max(self._avgdl, 1.0)), 1e-9)
                )
                for t in q_toks
                if t in tf
            )
            sem = _cosine(q_vec, self._sem_vecs[idx])
            total = bm25 + (1.5 * sem)
            if total > 0.0:
                scored.append((total, doc))
        scored.sort(key=lambda x: -x[0])
        return [
            Citation(
                source_id=d["source_id"],
                source_path=d["source_path"],
                section=d["section"],
                excerpt=str(d["content"])[:220],
                score=round(s, 4),
            )
            for s, d in scored[:top_k]
        ]

    @staticmethod
    def require_citations(answer: str, citations: list[Citation]) -> str:
        """Guarantees no policy-backed answer ships without verifiable citations."""
        if not citations:
            raise ValueError("Citation policy violation: answer must include at least one citation")
        refs = ", ".join(c.source_id for c in citations)
        return f"{answer} [Sources: {refs}]"
