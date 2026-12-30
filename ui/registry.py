"""Extensible Agent Registry describing Agents 1-8 for the virtual system UI."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class AgentDescriptor(BaseModel):
    """Metadata and live status contract for one agent in the multi-agent framework."""

    agent_number: int = Field(ge=1, le=20)
    id: str
    name: str
    short_name: str
    role: str
    layer: Literal["perception", "correlation", "forecasting", "exposure", "planning", "policy", "execution", "audit"]
    status: Literal["online", "planned", "offline"] = "planned"
    endpoint_prefix: str | None = None
    health_url: str | None = None
    feeds_into: list[str] = Field(default_factory=list)
    capabilities: list[str] = Field(default_factory=list)
    metrics: dict[str, Any] = Field(default_factory=dict)


def build_default_agent_registry() -> list[AgentDescriptor]:
    """Return the canonical registry of Agents 1-8 aligned with the research framework.

    New agents can be added here (or registered dynamically at runtime) so they
    automatically appear in the Virtual System Map and Inspector UI.
    """
    return [
        AgentDescriptor(
            agent_number=1,
            id="intelligence_agent",
            name="Agent 1: Intelligence Collection & Investigation",
            short_name="Intelligence",
            role="Collects KEV/NVD/EPSS/OTX/RSS & dynamic OSINT, normalizes provenance, and runs tool-using verification.",
            layer="perception",
            status="online",
            endpoint_prefix="/api/v1/intelligence",
            health_url="/health",
            feeds_into=["activity_forecasting_agent", "vuln_forecasting_agent", "zeroday_risk_agent"],
            capabilities=[
                "CISA KEV, NIST NVD, FIRST EPSS, AlienVault OTX",
                "RSS / Substack / Mastodon / Reddit / GitHub PoC discovery",
                "OpenRouter Qwen 9B Investigation Loop + SSRF-safe web reading",
                "Human Supervisor approval gate before OSINT promotion",
            ],
        ),
        AgentDescriptor(
            agent_number=2,
            id="activity_forecasting_agent",
            name="Agent 2: Threat Correlation & External Activity Forecasting",
            short_name="Threat Activity",
            role="Resolves entities into a temporal threat graph, clusters campaigns, and forecasts 7-day external threat activity surges.",
            layer="correlation",
            status="online",
            endpoint_prefix="/api/v1/activity",
            health_url="/api/v1/activity/health",
            feeds_into=["vuln_forecasting_agent", "zeroday_risk_agent", "relevance_agent"],
            capabilities=[
                "Cross-source entity/alias resolution & temporal IOC threat graph",
                "Community-based campaign & pre-CVE signal clustering",
                "Horizon-aware statistical surge forecasting (quasi-Poisson Z, PageRank, 80% intervals)",
                "Look-ahead-free historical backtesting & Agent 1 closed-loop feedback",
            ],
        ),
        AgentDescriptor(
            agent_number=3,
            id="vuln_forecasting_agent",
            name="Agent 3: Vulnerability Exploitation Forecasting",
            short_name="Exploit Forecast",
            role="Predicts near-term CVE exploitation probability and KEV lead-time from look-ahead-free history and Agent 2 surges.",
            layer="forecasting",
            status="online",
            endpoint_prefix="/api/v1/vuln-forecasts",
            health_url="/api/v1/vuln-forecasts/health",
            feeds_into=["relevance_agent", "response_planning_agent"],
            capabilities=[
                "Bulk daily EPSS + velocity (delta 7d/30d) + exploit maturity tiers (0-3)",
                "Edge exposure tagging & Agent 2 threat-graph surge fusion",
                "Dual triage queues (Patch Now / Verify First) & Agent 1 escalation loop",
                "Rolling ablation ladder (CVSS -> EPSS -> A1 -> A1+A2) & KEV lead-time metrics",
            ],
        ),
        AgentDescriptor(
            agent_number=4,
            id="zeroday_risk_agent",
            name="Agent 4: Emerging / Zero-Day Risk Assessment",
            short_name="Zero-Day Risk",
            role="Scores pre-CVE OSINT chatter, PoC repositories, and unnumbered threat signals before official CVE/CVSS publication.",
            layer="forecasting",
            status="planned",
            feeds_into=["relevance_agent", "response_planning_agent"],
            capabilities=[
                "Pre-CVE signal scoring from OSINT & dynamic news",
                "PoC weaponization & domain-reputation risk weighting",
                "Early escalation prior to NVD assignment",
            ],
        ),
        AgentDescriptor(
            agent_number=5,
            id="relevance_agent",
            name="Agent 5: Organisation Relevance Assessment",
            short_name="Org Relevance",
            role="Maps forecasted threats, CVEs, and clusters against organisational asset inventory, CPE versions, and reachability.",
            layer="exposure",
            status="planned",
            feeds_into=["response_planning_agent", "verification_agent"],
            capabilities=[
                "CPE & vendor/product asset matching",
                "Exploitation precondition & exposure checks",
                "Organisational blast-radius estimation",
            ],
        ),
        AgentDescriptor(
            agent_number=6,
            id="response_planning_agent",
            name="Agent 6: Incident Response Planning",
            short_name="Response Plan",
            role="Synthesizes prioritized patching, virtual-patching, detection, and containment playbooks with rollback steps.",
            layer="planning",
            status="planned",
            feeds_into=["verification_agent", "orchestration_agent"],
            capabilities=[
                "Playbook synthesis from verified intelligence & forecasts",
                "Patch vs. compensating control trade-off analysis",
                "Rollback & SLA-aware prioritization",
            ],
        ),
        AgentDescriptor(
            agent_number=7,
            id="verification_agent",
            name="Agent 7: Independent Verification",
            short_name="Verification",
            role="Independently audits threat claims, forecasts, and response playbooks against provenance before human sign-off.",
            layer="policy",
            status="planned",
            feeds_into=["orchestration_agent"],
            capabilities=[
                "Independent provenance & hallucination checks",
                "Cross-agent contradiction resolution",
                "Human Supervisor sign-off enforcement",
            ],
        ),
        AgentDescriptor(
            agent_number=8,
            id="orchestration_agent",
            name="Agent 8: Orchestration & Calibration",
            short_name="Orchestration",
            role="Coordinates multi-agent pipelines, uncertainty loops back to Agent 1, and tracks forecast calibration & audit logs.",
            layer="audit",
            status="planned",
            feeds_into=["intelligence_agent", "activity_forecasting_agent", "vuln_forecasting_agent"],
            capabilities=[
                "Closed-loop uncertainty routing across Agents 1-7",
                "Forecast calibration scoring (Brier, PR-AUC, lead-time)",
                "Immutable end-to-end decision lineage",
            ],
        ),
    ]
