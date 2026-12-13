"""Bounded, SSRF-safe tools callable by the Investigation Agent."""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, Any

import httpx
from sqlalchemy.orm import Session, sessionmaker

from agents.intelligence_agent.collectors.osint_search import (
    search_github_repos,
    search_google_news,
    search_mastodon_posts,
    search_reddit_posts,
)
from agents.intelligence_agent.config.settings import Settings
from agents.intelligence_agent.database.repository import IntelligenceRepository
from agents.intelligence_agent.processors.text_utils import (
    html_to_text_and_links,
    validate_public_http_url,
)
from agents.intelligence_agent.processors.validator import sanitize_untrusted_text
from shared.schemas.intelligence import IntelligenceQueryFilters

if TYPE_CHECKING:
    from agents.intelligence_agent.pipeline.ingestion import IngestionPipeline

logger = logging.getLogger(__name__)


class AgentToolbox:
    """Exposes local repository queries, safe webpage reading, and collector refresh as agent tools."""

    def __init__(
        self,
        settings: Settings,
        session_factory: sessionmaker[Session],
        pipeline: IngestionPipeline | None = None,
        web_client: httpx.AsyncClient | None = None,
        *,
        resolve_dns: bool = True,
    ) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.pipeline = pipeline
        self._web_client = web_client
        self._resolve_dns = resolve_dns

    def tool_definitions(
        self, *, allow_web_fetch: bool = True, allow_refresh: bool = True
    ) -> list[dict[str, Any]]:
        """Return OpenAI-compatible JSON tool schemas."""
        tools: list[dict[str, Any]] = [
            {
                "type": "function",
                "function": {
                    "name": "search_local_records",
                    "description": (
                        "Search normalized intelligence records already stored in the local database "
                        "by text keyword, CVE ID, or source name."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "query": {
                                "type": "string",
                                "description": "Keyword, product, vendor, malware, or threat term.",
                            },
                            "cve_id": {
                                "type": "string",
                                "description": "Optional CVE identifier (e.g. CVE-2024-1234).",
                            },
                            "source_name": {
                                "type": "string",
                                "description": "Optional source filter (cisa_kev, nist_nvd, first_epss, alienvault_otx, rss_osint).",
                            },
                            "limit": {
                                "type": "integer",
                                "description": "Maximum records to return (1-20).",
                            },
                        },
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_cve_summary",
                    "description": (
                        "Get the correlated multi-source view for a specific CVE across NVD, KEV, EPSS, OTX, and RSS."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "cve_id": {
                                "type": "string",
                                "description": "Canonical CVE identifier, e.g. CVE-2024-1234.",
                            }
                        },
                        "required": ["cve_id"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_record_details",
                    "description": "Retrieve full details, extracted entities, and evidence URLs for a record_id.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "record_id": {"type": "string", "description": "Target record UUID."}
                        },
                        "required": ["record_id"],
                    },
                },
            },
        ]

        if allow_web_fetch:
            tools.extend(
                [
                    {
                        "type": "function",
                        "function": {
                            "name": "fetch_webpage",
                            "description": (
                                "Fetch and extract readable plain text and outbound links from a public HTTP/HTTPS "
                                "reference URL (e.g. GitHub advisory/PoC, vendor bulletin, blog post)."
                            ),
                            "parameters": {
                                "type": "object",
                                "properties": {
                                    "url": {
                                        "type": "string",
                                        "description": "Public HTTP/HTTPS URL to inspect.",
                                    }
                                },
                                "required": ["url"],
                            },
                        },
                    },
                    {
                        "type": "function",
                        "function": {
                            "name": "search_web_osint",
                            "description": (
                                "Dynamically search live cybersecurity news, blogs, and articles across the web "
                                "for any CVE, vendor, product, malware, or threat campaign."
                            ),
                            "parameters": {
                                "type": "object",
                                "properties": {
                                    "query": {
                                        "type": "string",
                                        "description": "Search query (e.g. 'Ivanti VPN zero day exploit' or 'CVE-2024-1234').",
                                    },
                                    "limit": {
                                        "type": "integer",
                                        "description": "Max results to return (1-10).",
                                    },
                                },
                                "required": ["query"],
                            },
                        },
                    },
                    {
                        "type": "function",
                        "function": {
                            "name": "search_github_pocs",
                            "description": (
                                "Dynamically search public GitHub repositories for exploit PoCs or security advisories "
                                "matching a CVE, product, or vulnerability."
                            ),
                            "parameters": {
                                "type": "object",
                                "properties": {
                                    "query": {
                                        "type": "string",
                                        "description": "CVE ID or product/exploit search query.",
                                    },
                                    "limit": {
                                        "type": "integer",
                                        "description": "Max repositories to return (1-10).",
                                    },
                                },
                                "required": ["query"],
                            },
                        },
                    },
                    {
                        "type": "function",
                        "function": {
                            "name": "search_reddit",
                            "description": (
                                "Dynamically search public Reddit posts across all subreddits for emerging "
                                "vulnerability, exploit, or ransomware discussions."
                            ),
                            "parameters": {
                                "type": "object",
                                "properties": {
                                    "query": {
                                        "type": "string",
                                        "description": "Search query for Reddit posts.",
                                    },
                                    "limit": {
                                        "type": "integer",
                                        "description": "Max posts to return (1-10).",
                                    },
                                },
                                "required": ["query"],
                            },
                        },
                    },
                    {
                        "type": "function",
                        "function": {
                            "name": "search_mastodon",
                            "description": (
                                "Dynamically search InfoSec Mastodon (infosec.exchange) public posts for "
                                "researcher chatter on a CVE, malware, or product."
                            ),
                            "parameters": {
                                "type": "object",
                                "properties": {
                                    "query": {
                                        "type": "string",
                                        "description": "CVE, vendor, malware, or tag query.",
                                    },
                                    "limit": {
                                        "type": "integer",
                                        "description": "Max posts to return (1-10).",
                                    },
                                },
                                "required": ["query"],
                            },
                        },
                    },
                ]
            )

        if self.pipeline is not None and allow_refresh:
            tools.append(
                {
                    "type": "function",
                    "function": {
                        "name": "trigger_source_refresh",
                        "description": (
                            "Run a fresh collection cycle for one configured intelligence source "
                            "to check for newly published updates."
                        ),
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "source_name": {
                                    "type": "string",
                                    "description": (
                                        f"One of: {', '.join(self.pipeline.available_sources())}"
                                    ),
                                }
                            },
                            "required": ["source_name"],
                        },
                    },
                }
            )

        return tools

    async def execute(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        allow_web_fetch: bool = True,
        allow_refresh: bool = True,
    ) -> dict[str, Any]:
        """Dispatch a tool call safely and return a JSON-serializable result dict."""
        if tool_name == "search_local_records":
            return self._search_local_records(arguments)
        if tool_name == "get_cve_summary":
            return self._get_cve_summary(arguments)
        if tool_name == "get_record_details":
            return self._get_record_details(arguments)
        if tool_name == "fetch_webpage":
            if not allow_web_fetch:
                return {"error": "Web fetching is disabled for this investigation."}
            return await self._fetch_webpage(arguments)
        if tool_name in {
            "search_web_osint",
            "search_github_pocs",
            "search_reddit",
            "search_mastodon",
        }:
            if not allow_web_fetch:
                return {"error": "External search is disabled for this investigation."}
            if tool_name == "search_web_osint":
                return await self._search_web_osint(arguments)
            if tool_name == "search_github_pocs":
                return await self._search_github_pocs(arguments)
            if tool_name == "search_reddit":
                return await self._search_reddit(arguments)
            return await self._search_mastodon(arguments)
        if tool_name == "trigger_source_refresh":
            if not allow_refresh:
                return {"error": "Source refresh is disabled during this investigation."}
            return await self._trigger_source_refresh(arguments)
        return {"error": f"Unknown tool: {tool_name}"}

    def _search_local_records(self, args: dict[str, Any]) -> dict[str, Any]:
        limit = max(1, min(int(args.get("limit") or 8), 20))
        filters = IntelligenceQueryFilters(
            search=args.get("query") or None,
            cve_id=args.get("cve_id") or None,
            source_name=args.get("source_name") or None,
            limit=limit,
            offset=0,
        )
        with self.session_factory() as session:
            repo = IntelligenceRepository(session)
            items, total = repo.query_records(filters)

        return {
            "total": total,
            "items": [
                {
                    "record_id": r.record_id,
                    "source_name": r.source_name,
                    "source_url": r.source_url,
                    "intelligence_type": r.intelligence_type.value,
                    "verification_status": r.verification_status.value,
                    "confidence": r.confidence,
                    "cve_id": r.vulnerability_metrics.cve_id if r.vulnerability_metrics else None,
                    "title": r.title,
                    "description_preview": r.description[:400],
                    "evidence_urls": [e.url for e in r.evidence[:8]],
                }
                for r in items
            ],
        }

    def _get_cve_summary(self, args: dict[str, Any]) -> dict[str, Any]:
        cve_id = str(args.get("cve_id") or "").strip().upper()
        if not cve_id:
            return {"error": "Missing cve_id"}
        with self.session_factory() as session:
            repo = IntelligenceRepository(session)
            view = repo.get_cve_correlation(cve_id)
        if view is None:
            return {"found": False, "cve_id": cve_id}
        return {
            "found": True,
            "cve_id": view.cve_id,
            "sources": view.sources,
            "independent_source_count": view.independent_source_count,
            "is_kev": view.is_kev,
            "cvss_v3_score": view.cvss_v3_score,
            "cvss_severity": view.cvss_severity,
            "epss_score": view.epss_score,
            "epss_percentile": view.epss_percentile,
            "has_poc_reference": view.has_poc_reference,
            "has_patch_reference": view.has_patch_reference,
            "affected_products": view.affected_products[:20],
            "threat_actors": view.threat_actors[:20],
            "malware_families": view.malware_families[:20],
            "evidence_urls": [
                ev.url for rec in view.records for ev in rec.evidence
            ][:15],
        }

    def _get_record_details(self, args: dict[str, Any]) -> dict[str, Any]:
        record_id = str(args.get("record_id") or "").strip()
        if not record_id:
            return {"error": "Missing record_id"}
        with self.session_factory() as session:
            repo = IntelligenceRepository(session)
            rec = repo.get_record(record_id)
        if rec is None:
            return {"found": False, "record_id": record_id}
        return {
            "found": True,
            "record_id": rec.record_id,
            "source_name": rec.source_name,
            "source_url": rec.source_url,
            "source_trust_tier": rec.provenance.source_trust_tier.value,
            "verification_status": rec.verification_status.value,
            "confidence": rec.confidence,
            "title": rec.title,
            "description": rec.description[:3000],
            "entities": [
                {
                    "type": e.entity_type.value,
                    "value": e.value,
                    "extractor": e.extractor,
                }
                for e in rec.entities[:30]
            ],
            "evidence_urls": [ev.url for ev in rec.evidence[:15]],
        }

    async def _get_web_client(self) -> tuple[httpx.AsyncClient, bool]:
        if self._web_client is not None:
            return self._web_client, False
        return (
            httpx.AsyncClient(
                timeout=self.settings.http_timeout_seconds,
                headers={"User-Agent": self.settings.user_agent},
                follow_redirects=True,
            ),
            True,
        )

    async def _search_web_osint(self, args: dict[str, Any]) -> dict[str, Any]:
        query = str(args.get("query") or "").strip()
        if not query:
            return {"error": "Missing query"}
        limit = max(1, min(int(args.get("limit") or 6), 10))
        client, owns_client = await self._get_web_client()
        try:
            return await search_google_news(client, query, limit=limit)
        finally:
            if owns_client:
                await client.aclose()

    async def _search_reddit(self, args: dict[str, Any]) -> dict[str, Any]:
        query = str(args.get("query") or "").strip()
        if not query:
            return {"error": "Missing query"}
        limit = max(1, min(int(args.get("limit") or 6), 10))
        client, owns_client = await self._get_web_client()
        try:
            return await search_reddit_posts(client, query, limit=limit)
        finally:
            if owns_client:
                await client.aclose()

    async def _search_github_pocs(self, args: dict[str, Any]) -> dict[str, Any]:
        query = str(args.get("query") or "").strip()
        if not query:
            return {"error": "Missing query"}
        limit = max(1, min(int(args.get("limit") or 6), 10))
        client, owns_client = await self._get_web_client()
        try:
            return await search_github_repos(client, query, limit=limit)
        finally:
            if owns_client:
                await client.aclose()

    async def _search_mastodon(self, args: dict[str, Any]) -> dict[str, Any]:
        query = str(args.get("query") or "").strip()
        if not query:
            return {"error": "Missing query"}
        limit = max(1, min(int(args.get("limit") or 6), 10))
        client, owns_client = await self._get_web_client()
        try:
            return await search_mastodon_posts(client, query, limit=limit)
        finally:
            if owns_client:
                await client.aclose()

    async def _fetch_webpage(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_url = str(args.get("url") or "").strip()
        if not raw_url:
            return {"error": "Missing url"}
        if "news.google.com/rss/articles/" in raw_url.lower():
            return {
                "url": raw_url,
                "error": (
                    "Google News RSS wrapper links use JS redirects and cannot be read directly. "
                    "Use search_web_osint, search_github_pocs, or a direct publisher URL instead."
                ),
            }
        try:
            safe_url = validate_public_http_url(raw_url, resolve_dns=self._resolve_dns)
        except ValueError as exc:
            return {"error": str(exc), "url": raw_url}

        owns_client = self._web_client is None
        client = self._web_client or httpx.AsyncClient(
            timeout=self.settings.http_timeout_seconds,
            headers={"User-Agent": self.settings.user_agent},
            follow_redirects=True,
        )
        try:
            resp = await client.get(safe_url)
            resp.raise_for_status()
            raw_bytes = resp.content[: self.settings.agent_webpage_max_bytes]
            content_type = resp.headers.get("content-type", "").lower()
            if content_type and not any(
                t in content_type for t in ("text/", "json", "xml", "xhtml")
            ):
                return {
                    "url": safe_url,
                    "error": f"Unsupported content-type: {content_type}",
                }
            decoded = raw_bytes.decode("utf-8", errors="replace")
            if "html" in content_type or "<html" in decoded[:500].lower():
                text, links = html_to_text_and_links(decoded, base_url=safe_url)
            else:
                text, links = decoded, []
            clean_text = sanitize_untrusted_text(
                text, max_length=self.settings.agent_webpage_max_chars
            )
            return {
                "url": str(resp.url),
                "untrusted_external_text": clean_text,
                "outbound_links": links[:15],
            }
        except Exception as exc:
            logger.warning("[agent] fetch_webpage failed for %s: %s", safe_url, exc)
            return {"url": safe_url, "error": str(exc)}
        finally:
            if owns_client:
                await client.aclose()

    async def _trigger_source_refresh(self, args: dict[str, Any]) -> dict[str, Any]:
        if self.pipeline is None:
            return {"error": "Pipeline not available to refresh sources."}
        source_name = str(args.get("source_name") or "").strip()
        if source_name not in self.pipeline.available_sources():
            return {
                "error": f"Unknown source {source_name!r}",
                "available": self.pipeline.available_sources(),
            }
        summary = await self.pipeline.run_source(source_name)
        return json.loads(summary.model_dump_json())
