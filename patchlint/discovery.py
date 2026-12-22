"""Bounded, same-origin passive endpoint and client-side asset discovery."""

from __future__ import annotations

from html.parser import HTMLParser
import re
import json
import asyncio
from urllib.parse import urljoin, urlsplit, urlunsplit
import xml.etree.ElementTree as ET

import httpx


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag.lower() in {"a", "area", "link"} and values.get("href"):
            self.urls.append(values["href"] or "")
        if tag.lower() in {"script", "img", "source"} and values.get("src"):
            self.urls.append(values["src"] or "")


def _clean_url(raw: str, base: str, origin: tuple[str, str, int | None]) -> str | None:
    joined = urljoin(base, raw.strip())
    parsed = urlsplit(joined)
    port = parsed.port
    if (parsed.scheme.lower(), (parsed.hostname or "").lower(), port) != origin:
        return None
    path = parsed.path or "/"
    return urlunsplit((parsed.scheme, parsed.netloc, path, parsed.query, ""))


async def discover(client: httpx.AsyncClient, base_url: str, request_counter, rate_limit: float = 0.0) -> tuple[list[httpx.Response], list[tuple[str, str]]]:
    """Fetch bounded same-origin HTML/robots/sitemap endpoints and JS assets."""
    root = urlsplit(base_url)
    origin = (root.scheme.lower(), (root.hostname or "").lower(), root.port)
    root_url = base_url.rstrip("/") + "/"
    queue = [
        base_url,
        urljoin(root_url, "robots.txt"),
        urljoin(root_url, "sitemap.xml"),
        *(urljoin(root_url, path) for path in (
            "api", "rest", "graphql", "ftp/", "metrics", "actuator",
            "api-docs", "swagger.json", "assets/", "uploads/", "static/",
            "rest/admin/", "rest/admin", "openapi.json",
        )),
    ]
    visited: set[str] = set()
    responses: list[httpx.Response] = []
    scripts: list[tuple[str, str]] = []
    route_patterns = [
        re.compile(r"(?i)(?:['\"`])((?:/api|/rest|/graphql|/ftp|/metrics|/actuator|/api-docs|/swagger|/assets?)/[^'\"`\s<>]*)"),
        re.compile(r"(?i)(?:['\"`])((?:/api|/rest|/graphql|/ftp|/metrics|/actuator|/api-docs|/swagger)(?:/[^'\"`\s<>]*)?)"),
    ]
    while queue and len(visited) < 36:
        url = queue.pop(0)
        if url in visited:
            continue
        visited.add(url)
        if rate_limit > 0 and len(visited) > 1:
            await asyncio.sleep(1.0 / rate_limit)
        request_counter()
        try:
            response = await client.get(url, follow_redirects=False)
        except Exception:
            continue
        responses.append(response)
        if len(response.content) > 2_000_000:
            continue
        ctype = response.headers.get("content-type", "").lower()
        text = response.text
        path = urlsplit(url).path.lower()
        if "javascript" in ctype or path.endswith(".js"):
            scripts.append((url, text[:2_000_000]))
            for pattern in route_patterns:
                for match in pattern.finditer(text):
                    candidate = _clean_url(match.group(1), url, origin)
                    if candidate and candidate not in visited and candidate not in queue:
                        queue.append(candidate)
            for match in re.finditer(r"(?im)^\s*//[#@]\s*sourceMappingURL=(\S+)", text):
                candidate = _clean_url(match.group(1), url, origin)
                if candidate and candidate not in visited and candidate not in queue:
                    queue.append(candidate)
        elif path.endswith(".map") or "sourcemap" in ctype:
            try:
                source_map = json.loads(text)
                for source in source_map.get("sourcesContent", []):
                    if isinstance(source, str):
                        scripts.append((url, source[:2_000_000]))
            except (json.JSONDecodeError, AttributeError):
                pass
        elif path.endswith("robots.txt"):
            for line in text.splitlines():
                key, sep, value = line.partition(":")
                if sep and key.strip().lower() in {"sitemap", "allow", "disallow"}:
                    candidate = _clean_url(value.strip(), url, origin)
                    if candidate and candidate not in visited and candidate not in queue:
                        queue.append(candidate)
        elif path.endswith(".xml") or "xml" in ctype:
            try:
                for element in ET.fromstring(text).iter():
                    if element.tag.rsplit("}", 1)[-1].lower() == "loc" and element.text:
                        candidate = _clean_url(element.text, url, origin)
                        if candidate and candidate not in visited and candidate not in queue:
                            queue.append(candidate)
            except ET.ParseError:
                pass
        elif "text/html" in ctype:
            parser = _Links()
            try:
                parser.feed(text)
            except Exception:
                pass
            for link in parser.urls:
                candidate = _clean_url(link, url, origin)
                if not candidate:
                    continue
                if candidate.lower().split("?", 1)[0].endswith(".js"):
                    if candidate not in visited and candidate not in queue:
                        queue.append(candidate)
                elif len(visited) + len(queue) < 36 and candidate not in visited and candidate not in queue:
                    queue.append(candidate)
    return responses, scripts
