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
    """Return the canonical registry of Agents 1-8.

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
            feeds_into=["correlation_agent", "forecasting_agent"],
            capabilities=[
                "CISA KEV, NIST NVD, FIRST EPSS, AlienVault OTX",
                "RSS / Substack / Mastodon / Reddit / GitHub PoC discovery",
                "OpenRouter Qwen 9B Investigation Loop + SSRF-safe web reading",
                "Human Supervisor approval gate before OSINT promotion",
            ],
        ),
        AgentDescriptor(
            agent_number=2,
            id="correlation_agent",
            name="Agent 2: Threat Correlation & Knowledge Graph",
            short_name="Correlation",
            role="Links CVEs, pre-CVE emerging signals, actors, malware, and IOCs into an evolving threat graph.",
            layer="correlation",
            status="planned",
            feeds_into=["forecasting_agent", "exposure_agent"],
            capabilities=[
                "Cross-source entity resolution",
                "Pre-CVE campaign clustering",
                "Temporal attack graph construction",
            ],
        ),
        AgentDescriptor(
            agent_number=3,
            id="forecasting_agent",
            name="Agent 3: Threat & Exploitation Forecasting",
            short_name="Forecasting",
            role="Predicts near-term exploitation likelihood and requests targeted evidence from Agent 1 when uncertain.",
            layer="forecasting",
            status="planned",
            feeds_into=["exposure_agent", "planning_agent"],
            capabilities=[
                "Look-ahead-free exploitation probability forecasting",
                "Uncertainty-driven investigation queries to Agent 1",
                "Early-warning surge detection",
            ],
        ),
        AgentDescriptor(
            agent_number=4,
            id="exposure_agent",
            name="Agent 4: Asset & Exposure Assessment",
            short_name="Exposure",
            role="Maps incoming CVEs and exploitation preconditions against internal asset inventory and configs.",
            layer="exposure",
            status="planned",
            feeds_into=["planning_agent", "policy_agent"],
            capabilities=[
                "CPE/product version matching",
                "Precondition reachability checks",
                "Blast-radius estimation",
            ],
        ),
        AgentDescriptor(
            agent_number=5,
            id="planning_agent",
            name="Agent 5: Proactive Response Planning",
            short_name="Planning",
            role="Generates prioritized mitigation, patching, detection, and containment playbooks.",
            layer="planning",
            status="planned",
            feeds_into=["policy_agent", "execution_agent"],
            capabilities=[
                "Playbook synthesis from verified intel",
                "Patch vs. compensating control trade-offs",
                "Rollback plan generation",
            ],
        ),
        AgentDescriptor(
            agent_number=6,
            id="policy_agent",
            name="Agent 6: Supervisable Policy & Risk Gate",
            short_name="Policy Gate",
            role="Enforces human-in-the-loop checkpoints, SLA rules, and safety guardrails before response actions.",
            layer="policy",
            status="planned",
            feeds_into=["execution_agent"],
            capabilities=[
                "Risk-threshold approval routing",
                "Evidence provenance verification",
                "Supervisor sign-off enforcement",
            ],
        ),
        AgentDescriptor(
            agent_number=7,
            id="execution_agent",
            name="Agent 7: Supervised Action Execution",
            short_name="Execution",
            role="Executes approved defensive actions (tickets, firewall/EDR rules, detection signatures).",
            layer="execution",
            status="planned",
            feeds_into=["audit_agent"],
            capabilities=[
                "Idempotent playbook execution",
                "Dry-run simulation mode",
                "Automated rollback on health failure",
            ],
        ),
        AgentDescriptor(
            agent_number=8,
            id="audit_agent",
            name="Agent 8: Audit & Calibration",
            short_name="Audit",
            role="Logs end-to-end decision lineage and evaluates forecast accuracy and response outcomes.",
            layer="audit",
            status="planned",
            feeds_into=["intelligence_agent", "forecasting_agent"],
            capabilities=[
                "Immutable decision trace archive",
                "Forecast calibration scoring",
                "Post-incident feedback loop",
            ],
        ),
    ]
