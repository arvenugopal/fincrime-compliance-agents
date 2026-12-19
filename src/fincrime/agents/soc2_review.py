"""Agent 3: LangGraph SOC 2 Type II Report Review Agent mapping findings to MAS TRM & NIST 800-53 (OSCAL)."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from fincrime.control.layer import ControlLayer
from fincrime.extractors.documents import parse_soc2_pdf
from fincrime.llm.gateway import ModelGateway
from fincrime.models import Citation, SOC2CaseOutput, SOC2FindingItem, SOC2Input
from fincrime.rag.store import PermissionAwareRAG

_CONTROL_KEYWORDS: tuple[tuple[str, str, str, str, str], ...] = (
    ("mas-trm-9.1", "AC-2, AC-6, IA-2(1)", "CC6.1", "HIGH", "access|revocation|mfa|termination"),
    ("mas-trm-11.2", "CM-3, CM-5", "CC8.1", "HIGH", "change|cab|peer review|deployment"),
    ("mas-trm-12.1", "SC-8, SC-12, SC-28", "CC6.6", "CRITICAL", "encrypt|tls|kms|key rotation"),
    ("mas-trm-14.1", "AU-2, AU-6, AU-9", "CC7.2", "HIGH", "log|siem|audit|monitoring"),
    ("mas-trm-15.1", "CP-4, CP-9", "A1.2", "MEDIUM", "backup|recovery|dr test"),
    ("mas-trm-5.2", "SR-3, SA-9", "CC9.2", "MEDIUM", "subservice|carve-out|cuec"),
)


class SOC2State(TypedDict, total=False):
    case_id: str
    review_input: dict[str, Any]
    sections: list[dict[str, Any]]
    output: dict[str, Any]


class SOC2ReviewAgent:
    """Maps vendor SOC 2 findings to MAS TRM & NIST 800-53 via OSCAL with (page, section) citations."""

    agent_name = "soc2_review"

    def __init__(
        self,
        *,
        control: ControlLayer,
        rag: PermissionAwareRAG,
        gateway: ModelGateway,
    ) -> None:
        self.control = control
        self.rag = rag
        self.gateway = gateway
        self._graph = self._compile()

    def _compile(self) -> Any:
        def extract_pdf(state: SOC2State) -> dict[str, Any]:
            inp = SOC2Input.model_validate(state["review_input"])
            self.control.authorize_tool(
                case_id=state["case_id"],
                agent="soc2_review",
                tenant_id=inp.tenant_id,
                tool_name="parse_soc2_pdf",
            )
            if inp.pdf_path and Path(inp.pdf_path).exists():
                sections = parse_soc2_pdf(Path(inp.pdf_path))
            else:
                sections = list(inp.raw_sections)
            return {"sections": sections}

        def map_and_report(state: SOC2State) -> dict[str, Any]:
            inp = SOC2Input.model_validate(state["review_input"])
            sections = state["sections"]
            self.control.authorize_tool(
                case_id=state["case_id"],
                agent="soc2_review",
                tenant_id=inp.tenant_id,
                tool_name="map_oscal_controls",
            )
            findings: list[SOC2FindingItem] = []
            citations: list[Citation] = []
            covered_controls: set[str] = set()

            for sec in sections:
                page = int(sec.get("page", 1))
                section_title = str(sec.get("section", f"Page {page}"))
                text = str(sec.get("text", ""))
                lower = text.lower()

                matched_ctrl = _CONTROL_KEYWORDS[0]
                for ctrl_id, nist, tsc, sev, kw_group in _CONTROL_KEYWORDS:
                    if any(k in lower for k in kw_group.split("|")):
                        matched_ctrl = (ctrl_id, nist, tsc, sev, kw_group)
                        covered_controls.add(ctrl_id)
                        break

                ctrl_id, nist, tsc, sev, _ = matched_ctrl
                if any(
                    w in lower
                    for w in ("exception noted", "failed", "not revoked", "without approval")
                ):
                    findings.append(
                        SOC2FindingItem(
                            finding_type="exception",
                            severity=sev,  # type: ignore[arg-type]
                            mas_trm_control_id=ctrl_id,
                            nist_800_53=nist,
                            tsc_id=tsc,
                            page=page,
                            section=section_title,
                            description=text[:260],
                        )
                    )
                    citations.append(
                        Citation(
                            source_id=f"{inp.review_id}-p{page}",
                            source_path=inp.pdf_path or f"soc2:{inp.review_id}",
                            section=section_title,
                            page=page,
                            excerpt=text[:200],
                            score=1.0,
                        )
                    )
                elif any(w in lower for w in ("carve-out", "carved out", "excluded subservice")):
                    findings.append(
                        SOC2FindingItem(
                            finding_type="carve_out",
                            severity="MEDIUM",
                            mas_trm_control_id="mas-trm-5.2",
                            nist_800_53="SR-3, SA-9",
                            tsc_id="CC9.2",
                            page=page,
                            section=section_title,
                            description=text[:260],
                        )
                    )
                    citations.append(
                        Citation(
                            source_id=f"{inp.review_id}-p{page}",
                            source_path=inp.pdf_path or f"soc2:{inp.review_id}",
                            section=section_title,
                            page=page,
                            excerpt=text[:200],
                            score=0.95,
                        )
                    )
                elif any(
                    w in lower
                    for w in ("not encrypted", "missing control", "not tested", "no immutable")
                ):
                    findings.append(
                        SOC2FindingItem(
                            finding_type="missing_control",
                            severity="CRITICAL" if ctrl_id == "mas-trm-12.1" else sev,  # type: ignore[arg-type]
                            mas_trm_control_id=ctrl_id,
                            nist_800_53=nist,
                            tsc_id=tsc,
                            page=page,
                            section=section_title,
                            description=text[:260],
                        )
                    )
                    citations.append(
                        Citation(
                            source_id=f"{inp.review_id}-p{page}",
                            source_path=inp.pdf_path or f"soc2:{inp.review_id}",
                            section=section_title,
                            page=page,
                            excerpt=text[:200],
                            score=0.98,
                        )
                    )

            self.control.authorize_tool(
                case_id=state["case_id"],
                agent="soc2_review",
                tenant_id=inp.tenant_id,
                tool_name="rag.query",
            )
            rag_cites = self.rag.query(
                "MAS TRM SOC 2 third-party carve-out encryption logging",
                tenant_id=inp.tenant_id,
                top_k=2,
            )
            citations.extend(rag_cites)

            exc_n = sum(1 for f in findings if f.finding_type == "exception")
            miss_n = sum(1 for f in findings if f.finding_type == "missing_control")
            carve_n = sum(1 for f in findings if f.finding_type == "carve_out")
            has_critical = any(f.severity == "CRITICAL" for f in findings)

            if inp.opinion_type == "adverse" or has_critical:
                rec = "reject"
                requires_approval = True
                approval_action = "accept_vendor_exception"
            elif findings or inp.opinion_type == "qualified":
                rec = "conditional_approve"
                requires_approval = True
                approval_action = "accept_vendor_exception"
            else:
                rec = "approve"
                requires_approval = False
                approval_action = None

            lines = [
                f"# SOC 2 Type II Review — {inp.vendor_name} ({inp.report_period})",
                f"- **Opinion:** `{inp.opinion_type}` | **Recommendation:** `{rec}`",
                f"- **Exceptions:** {exc_n} | **Missing Controls:** {miss_n} | **Carve-Outs:** {carve_n}",
                "",
                "## Findings Mapped to MAS TRM & NIST 800-53 (OSCAL)",
            ]
            for f in findings:
                lines.append(
                    f"- **[{f.severity}] {f.finding_type}** — `{f.mas_trm_control_id}` "
                    f"(NIST `{f.nist_800_53}`, TSC `{f.tsc_id}`) — Page {f.page}, {f.section}: "
                    f"{f.description}"
                )
            if not findings:
                lines.append("- No exceptions, missing controls, or carve-outs noted.")

            report_md, gr_actions, p_tok, c_tok = self.gateway.summarize(
                f"SOC 2 review {inp.vendor_name} {inp.review_id}",
                draft_answer="\n".join(lines),
                has_citations=bool(citations),
            )
            self.control.budget.charge(
                case_id=state["case_id"],
                agent="soc2_review",
                tenant_id=inp.tenant_id,
                model_id=self.gateway.model_id,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
            )

            out = SOC2CaseOutput(
                case_id=state["case_id"],
                tenant_id=inp.tenant_id,
                review_id=inp.review_id,
                vendor_name=inp.vendor_name,
                opinion_type=inp.opinion_type,
                findings=findings,
                mapped_controls_count=max(len(covered_controls), len(findings)),
                exceptions_count=exc_n,
                missing_controls_count=miss_n,
                carve_outs_count=carve_n,
                requires_human_approval=requires_approval,
                approval_action=approval_action,
                overall_recommendation=rec,  # type: ignore[arg-type]
                reviewer_report_md=report_md,
                citations=citations,
                guardrail_actions=gr_actions,
                model_id=self.gateway.model_id,
            )
            return {"output": out.model_dump()}

        g: StateGraph = StateGraph(SOC2State)
        g.add_node("extract_pdf", extract_pdf)
        g.add_node("map_and_report", map_and_report)
        g.add_edge(START, "extract_pdf")
        g.add_edge("extract_pdf", "map_and_report")
        g.add_edge("map_and_report", END)
        return g.compile()

    def run(self, review: SOC2Input, *, case_id: str | None = None) -> SOC2CaseOutput:
        cid = case_id or f"SOC2-{uuid.uuid4().hex[:8].upper()}"
        final = self._graph.invoke({"case_id": cid, "review_input": review.model_dump()})
        return SOC2CaseOutput.model_validate(final["output"])
