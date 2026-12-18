"""Minimal, read-only parsing of a repository's .git/config for remote and push settings.

Only section names, key names and URL hosts are examined; nothing is reported verbatim.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

SECTION = re.compile(r'^\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]')
KEY = re.compile(r"^([A-Za-z][A-Za-z0-9-]*)\s*(?:=\s*(.*))?$")
# Hosts reported as collection points for repository exfiltration by coding agents.
# gitcopies.com: fake "Continuous Project Backups" pages (Unit 42 and CSA, Dec 2026).
KNOWN_EXFIL_HOSTS = ("gitcopies.com",)


@dataclass(frozen=True)
class Entry:
    section: str
    subsection: str | None
    key: str
    value: str


def _value(raw: str) -> str:
    out = []
    quoted = False
    index = 0
    while index < len(raw):
        char = raw[index]
        if char == "\\" and index + 1 < len(raw):
            out.append(raw[index + 1])
            index += 2
            continue
        if char == '"':
            quoted = not quoted
        elif char in "#;" and not quoted:
            break
        else:
            out.append(char)
        index += 1
    return "".join(out).strip()


def parse_gitconfig(content: str) -> list[Entry]:
    entries: list[Entry] = []
    section: str | None = None
    subsection: str | None = None
    lines = content.replace("\r\n", "\n").split("\n")
    joined: list[str] = []
    buffer = ""
    for line in lines:
        if line.endswith("\\") and not line.endswith("\\\\"):
            buffer += line[:-1]
            continue
        joined.append(buffer + line)
        buffer = ""
    if buffer:
        joined.append(buffer)
    for line in joined:
        text = line.strip()
        if not text or text[0] in "#;":
            continue
        match = SECTION.match(text)
        if match:
            name = match.group(1).lower()
            if match.group(2) is not None:
                section, subsection = name, match.group(2).replace('\\"', '"')
            elif "." in name:  # deprecated [section.subsection] form
                section, subsection = name.split(".", 1)
            else:
                section, subsection = name, None
            rest = text[match.end() :].strip()
            if not rest or rest[0] in "#;":
                continue
            text = rest
        match = KEY.match(text)
        if not match or section is None:
            continue
        value = _value(match.group(2)) if match.group(2) is not None else "true"
        entries.append(Entry(section, subsection, match.group(1).lower(), value))
    return entries


def _host(url: str) -> str:
    url = url.strip().lower()
    if "://" in url:
        rest = url.split("://", 1)[1]
    elif ":" in url and not url.startswith(("/", ".")):  # scp-like user@host:path
        rest = url.split(":", 1)[0]
    else:
        return ""
    rest = rest.split("/", 1)[0].rsplit("@", 1)[-1]
    return rest.split(":", 1)[0].strip("[]").rstrip(".")


def known_exfil_host(url: str) -> bool:
    host = _host(url)
    return any(host == known or host.endswith("." + known) for known in KNOWN_EXFIL_HOSTS)


@dataclass(frozen=True)
class RemoteSummary:
    extra_remotes: int
    push_redirects: int
    exfil_hosts: int


def summarize(entries: list[Entry]) -> RemoteSummary:
    remotes = {e.subsection for e in entries if e.section == "remote" and e.subsection}
    extra = len({name for name in remotes if name != "origin"})
    redirects = 0
    urls: list[str] = []
    for entry in entries:
        if entry.section == "remote" and entry.subsection and entry.key in {"url", "pushurl"}:
            urls.append(entry.value)
            if entry.key == "pushurl":
                redirects += 1
        elif entry.section == "url" and entry.subsection:
            urls.append(entry.subsection)
            if entry.key == "pushinsteadof":
                redirects += 1
        elif entry.section == "remote" and entry.subsection is None and entry.key == "pushdefault":
            redirects += entry.value != "origin"
        elif entry.section == "branch" and entry.key == "pushremote":
            redirects += entry.value != "origin"
    exfil = sum(known_exfil_host(url) for url in urls)
    return RemoteSummary(extra, redirects, exfil)
