"""
BFSG VirusTotal MCP Server
Exposes VirusTotal API to Claude for file, URL, hash, IP, and domain analysis.
"""

import os
import json
import httpx
from mcp.types import Tool, TextContent
from base import BFSGMCPBase

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
BASE_URL = "https://www.virustotal.com/api/v3"
HEADERS = {"x-apikey": VT_API_KEY}


class VirusTotalMCP(BFSGMCPBase):
    server_name = "bfsg-virustotal"
    server_version = "1.0.0"
    server_description = (
        "BFSG VirusTotal MCP — Analyze files, URLs, IPs, and domains against 70+ AV engines and threat intel sources. "
        "IoC enrichment, malware analysis, and threat reputation scoring."
    )

    def get_tools(self) -> list[Tool]:
        return [
            Tool(
                name="vt_hash",
                description="Look up a file by MD5, SHA1, or SHA256 hash. Returns AV scan results, threat labels, behavior summary, and relationships.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "hash": {"type": "string", "description": "File hash (MD5, SHA1, or SHA256)"},
                    },
                    "required": ["hash"],
                },
            ),
            Tool(
                name="vt_url",
                description="Analyze a URL against VirusTotal. Returns scan results, category, reputation, and last analysis stats.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "description": "URL to analyze"},
                    },
                    "required": ["url"],
                },
            ),
            Tool(
                name="vt_ip",
                description="Look up an IP address in VirusTotal. Returns reputation, country, ASN, detected URLs, and communicating samples.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "ip": {"type": "string", "description": "IPv4 or IPv6 address"},
                    },
                    "required": ["ip"],
                },
            ),
            Tool(
                name="vt_domain",
                description="Look up a domain in VirusTotal. Returns reputation, DNS records, subdomains, communicating files, and detected URLs.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "domain": {"type": "string", "description": "Domain name (e.g. malware.example.com)"},
                    },
                    "required": ["domain"],
                },
            ),
            Tool(
                name="vt_search",
                description="Search VirusTotal intelligence using VT query syntax. Supports file, URL, IP, and domain searches with filters.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "VT search query (e.g. 'entity:file tag:ransomware positives:5+')"},
                        "limit": {"type": "integer", "description": "Results to return (default 10)", "default": 10},
                    },
                    "required": ["query"],
                },
            ),
        ]

    async def call_tool(self, name: str, arguments: dict) -> list[TextContent]:
        if not VT_API_KEY:
            return [TextContent(type="text", text="Error: VIRUSTOTAL_API_KEY not configured.")]

        async with httpx.AsyncClient(timeout=30, headers=HEADERS) as client:
            def summarize_stats(attrs: dict) -> dict:
                stats = attrs.get("last_analysis_stats", {})
                return {
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "undetected": stats.get("undetected", 0),
                    "total_engines": sum(stats.values()),
                    "reputation": attrs.get("reputation", 0),
                    "threat_names": list(set(
                        v.get("result") for v in attrs.get("last_analysis_results", {}).values()
                        if v.get("category") == "malicious" and v.get("result")
                    ))[:10],
                }

            if name == "vt_hash":
                r = await client.get(f"{BASE_URL}/files/{arguments['hash']}")
                if r.status_code == 404:
                    return [TextContent(type="text", text="Hash not found in VirusTotal database.")]
                if r.status_code != 200:
                    return [TextContent(type="text", text=f"VT error {r.status_code}: {r.text[:300]}")]
                attrs = r.json().get("data", {}).get("attributes", {})
                result = {
                    "sha256": attrs.get("sha256"),
                    "md5": attrs.get("md5"),
                    "file_type": attrs.get("type_description"),
                    "size": attrs.get("size"),
                    "first_seen": attrs.get("first_submission_date"),
                    "last_seen": attrs.get("last_submission_date"),
                    "names": attrs.get("names", [])[:5],
                    "tags": attrs.get("tags", []),
                    **summarize_stats(attrs),
                }
                return [TextContent(type="text", text=json.dumps(result, indent=2))]

            elif name == "vt_url":
                import base64
                url_id = base64.urlsafe_b64encode(arguments["url"].encode()).decode().rstrip("=")
                r = await client.get(f"{BASE_URL}/urls/{url_id}")
                if r.status_code == 404:
                    return [TextContent(type="text", text="URL not found. May need to submit for scanning first.")]
                if r.status_code != 200:
                    return [TextContent(type="text", text=f"VT error {r.status_code}: {r.text[:300]}")]
                attrs = r.json().get("data", {}).get("attributes", {})
                result = {
                    "url": attrs.get("url"),
                    "categories": attrs.get("categories", {}),
                    "last_final_url": attrs.get("last_final_url"),
                    **summarize_stats(attrs),
                }
                return [TextContent(type="text", text=json.dumps(result, indent=2))]

            elif name == "vt_ip":
                r = await client.get(f"{BASE_URL}/ip_addresses/{arguments['ip']}")
                if r.status_code != 200:
                    return [TextContent(type="text", text=f"VT error {r.status_code}: {r.text[:300]}")]
                attrs = r.json().get("data", {}).get("attributes", {})
                result = {
                    "ip": arguments["ip"],
                    "country": attrs.get("country"),
                    "asn": attrs.get("asn"),
                    "as_owner": attrs.get("as_owner"),
                    "network": attrs.get("network"),
                    **summarize_stats(attrs),
                }
                return [TextContent(type="text", text=json.dumps(result, indent=2))]

            elif name == "vt_domain":
                r = await client.get(f"{BASE_URL}/domains/{arguments['domain']}")
                if r.status_code != 200:
                    return [TextContent(type="text", text=f"VT error {r.status_code}: {r.text[:300]}")]
                attrs = r.json().get("data", {}).get("attributes", {})
                result = {
                    "domain": arguments["domain"],
                    "registrar": attrs.get("registrar"),
                    "creation_date": attrs.get("creation_date"),
                    "categories": attrs.get("categories", {}),
                    "dns_records": attrs.get("last_dns_records", [])[:10],
                    **summarize_stats(attrs),
                }
                return [TextContent(type="text", text=json.dumps(result, indent=2))]

            elif name == "vt_search":
                r = await client.get(f"{BASE_URL}/intelligence/search", params={
                    "query": arguments["query"],
                    "limit": min(arguments.get("limit", 10), 40),
                })
                if r.status_code != 200:
                    return [TextContent(type="text", text=f"VT error {r.status_code}: {r.text[:300]}")]
                data = r.json()
                hits = [
                    {"id": item.get("id"), "type": item.get("type"), **{k: v for k, v in item.get("attributes", {}).items() if k in ["sha256", "url", "ip_address", "id", "reputation", "last_analysis_stats"]}}
                    for item in data.get("data", [])
                ]
                return [TextContent(type="text", text=json.dumps(hits, indent=2))]

        return [TextContent(type="text", text=f"Unknown tool: {name}")]


if __name__ == "__main__":
    VirusTotalMCP().run()

def main():
    server = __import__(__name__.replace(".server",""), fromlist=[""])
    pass
