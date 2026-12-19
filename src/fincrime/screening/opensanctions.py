"""OpenSanctions-format sanctions and PEP screening against local synthetic sample entities."""

from __future__ import annotations

import json
import re
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any

from fincrime.models import ScreeningHit


def _normalize_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", name.lower()).strip()


class OpenSanctionsScreener:
    """Exact and fuzzy screening over synthetic OpenSanctions FollowTheMoney JSON."""

    def __init__(self, sample_path: Path, threshold: float = 0.80) -> None:
        raw = json.loads(sample_path.read_text(encoding="utf-8"))
        self.entities: list[dict[str, Any]] = list(raw.get("entities", []))
        self.threshold = threshold

    def screen(self, name: str, aliases: list[str] | None = None) -> list[ScreeningHit]:
        candidates = [name, *(aliases or [])]
        hits: list[ScreeningHit] = []
        seen: set[str] = set()
        for query in candidates:
            q_norm = _normalize_name(query)
            if not q_norm:
                continue
            for entity in self.entities:
                eid = entity["id"]
                if eid in seen:
                    continue
                terms = [entity["caption"], *entity.get("aliases", [])]
                best_score = 0.0
                best_alias = ""
                for term in terms:
                    t_norm = _normalize_name(term)
                    if not t_norm:
                        continue
                    score = (
                        1.0 if q_norm == t_norm else SequenceMatcher(None, q_norm, t_norm).ratio()
                    )
                    if q_norm in t_norm or t_norm in q_norm:
                        score = max(score, 0.90)
                    if score > best_score:
                        best_score = score
                        best_alias = term
                if best_score >= self.threshold:
                    seen.add(eid)
                    hits.append(
                        ScreeningHit(
                            entity_id=eid,
                            caption=entity["caption"],
                            topics=list(entity.get("topics", [])),
                            program=str(entity.get("program", "SYNTH")),
                            match_score=round(best_score, 3),
                            matched_alias=best_alias,
                        )
                    )
        hits.sort(key=lambda h: -h.match_score)
        return hits
