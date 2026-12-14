"""Split knowledge documents into heading-based chunks with metadata (deterministic, offline).

Each `## ` section becomes one chunk; a section longer than MAX_TOKENS is split into windows of
MAX_TOKENS with ~12% overlap. Every chunk keeps its document title and section heading in the text
so it stays understandable on its own.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import tiktoken

MAX_TOKENS = 700  # spec: 500 to 800 tokens
OVERLAP = 84  # ~12% (spec: 10 to 15%)
_ENC = tiktoken.get_encoding("cl100k_base")  # tokenizer used by text-embedding-3-*

_FRONT = re.compile(r"\A---\s*\n(.*?)\n---\s*\n", re.S)
_META = re.compile(r"^<!--\s*(.*?)\s*-->\s*$", re.M)
_CWE = re.compile(r"^CWE-\d{1,5}$")
_OWASP = re.compile(r"^A\d{2}:\d{4}$")


@dataclass
class Chunk:
    id: str
    content: str
    title: str
    source: str
    url: str
    topic: str
    language: str
    cwe_id: list[str] = field(default_factory=list)
    owasp_id: str | None = None
    rule_id: str | None = None
    mandatory: bool = False

    def to_document(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


def count_tokens(text: str) -> int:
    return len(_ENC.encode(text))


def _kv(block: str, sep: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in re.split(sep, block):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k.strip().lower()] = v.strip()
    return out


def _windows(text: str) -> list[str]:
    tokens = _ENC.encode(text)
    if len(tokens) <= MAX_TOKENS:
        return [text]
    step = MAX_TOKENS - OVERLAP
    return [_ENC.decode(tokens[i : i + MAX_TOKENS]) for i in range(0, len(tokens) - OVERLAP, step)]


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60] or "section"


def parse_document(path: Path) -> list[Chunk]:
    raw = path.read_text(encoding="utf-8")
    m = _FRONT.match(raw)
    if not m:
        raise ValueError(f"{path.name}: missing front matter (source, url, topic, language)")
    defaults = _kv(m.group(1), r"\n")
    for key in ("source", "url", "topic", "language"):
        if not defaults.get(key):
            raise ValueError(f"{path.name}: front matter needs '{key}'")
    body = raw[m.end() :]
    doc_title = next((ln[2:].strip() for ln in body.splitlines() if ln.startswith("# ")), path.stem)

    chunks: list[Chunk] = []
    for section in re.split(r"^(?=## )", body, flags=re.M):
        if not section.startswith("## "):
            continue
        heading, _, text = section.partition("\n")
        heading = heading[3:].strip()
        meta: dict[str, str] = {}
        if mm := _META.search(text):
            meta = _kv(mm.group(1), r";")
            text = _META.sub("", text, count=1)
        text = text.strip()
        if not text:
            continue

        cwes = [c.strip() for c in meta.get("cwe_id", "").split(",") if c.strip()]
        bad = [c for c in cwes if not _CWE.match(c)]
        owasp = meta.get("owasp_id") or None
        if bad or (owasp and not _OWASP.match(owasp)):
            raise ValueError(f"{path.name} / {heading}: malformed cwe_id {bad} or owasp_id {owasp!r}")

        for n, piece in enumerate(_windows(text)):
            chunks.append(
                Chunk(
                    id=f"{_slug(path.stem)}-{_slug(heading)}-{n}",
                    content=f"{doc_title} > {heading}\n\n{piece}",
                    title=heading,
                    source=defaults["source"],
                    url=meta.get("url", defaults["url"]),
                    topic=defaults["topic"],
                    language=defaults["language"],
                    cwe_id=cwes,
                    owasp_id=owasp,
                    rule_id=meta.get("rule_id") or None,
                    mandatory=meta.get("mandatory", "false").lower() == "true",
                )
            )
    return chunks


def load_corpus(data_dir: Path) -> list[Chunk]:
    chunks = [
        c for p in sorted(data_dir.glob("*.md")) if p.name.lower() != "readme.md" for c in parse_document(p)
    ]
    ids = [c.id for c in chunks]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ValueError(f"duplicate chunk ids: {sorted(dupes)}")
    return chunks
