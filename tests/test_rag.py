import math
import re
from collections import Counter
from pathlib import Path

import pytest

from common.config import Settings
from evaluation.rag_eval import evaluate, load_questions
from rag import chunking
from rag.chunking import MAX_TOKENS, count_tokens, load_corpus, parse_document
from rag.index_schema import build_index
from rag.retrieve import Passage, build_filter, format_passages, retrieve

DATA = Path(__file__).resolve().parent.parent / "rag" / "data"


@pytest.fixture(scope="module")
def corpus():
    return load_corpus(DATA)


# ------------------------------------------------------------------ corpus quality
def test_corpus_loads_with_metadata(corpus):
    assert len(corpus) >= 60
    assert {c.topic for c in corpus} == {"owasp-top10", "cwe", "secure-coding", "org-standard", "remediation"}
    for c in corpus:
        assert c.source and c.url and c.title and c.language in {"python", "javascript", "any"}
        assert count_tokens(c.content) <= MAX_TOKENS + 50  # heading prefix allowance
        assert all(re.fullmatch(r"CWE-\d+", x) for x in c.cwe_id)


def test_corpus_covers_every_seeded_cwe(corpus):
    seeded = {"CWE-89", "CWE-78", "CWE-798", "CWE-259", "CWE-502", "CWE-327", "CWE-330", "CWE-1395",
              "CWE-489", "CWE-193", "CWE-476", "CWE-772", "CWE-775", "CWE-396", "CWE-390"}  # fmt: skip
    covered = {x for c in corpus for x in c.cwe_id}
    assert seeded <= covered, seeded - covered


def test_org_rules_have_ids(corpus):
    rules = [c for c in corpus if c.topic == "org-standard"]
    assert rules and all(c.rule_id and c.rule_id.startswith("CG-STD-") for c in rules)
    assert any(c.mandatory for c in rules) and any(not c.mandatory for c in rules)


def test_parse_rejects_bad_documents(tmp_path):
    (tmp_path / "a.md").write_text("# no front matter\n## X\ntext\n", encoding="utf-8")
    with pytest.raises(ValueError, match="front matter"):
        parse_document(tmp_path / "a.md")
    (tmp_path / "b.md").write_text(
        "---\nsource: s\nurl: u\ntopic: t\nlanguage: any\n---\n## X\n<!-- cwe_id: SQLI -->\ntext\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="malformed"):
        parse_document(tmp_path / "b.md")


def test_long_section_split_with_overlap(tmp_path, monkeypatch):
    monkeypatch.setattr(chunking, "MAX_TOKENS", 50)
    monkeypatch.setattr(chunking, "OVERLAP", 6)
    words = " ".join(f"word{i}" for i in range(200))
    (tmp_path / "c.md").write_text(
        f"---\nsource: s\nurl: u\ntopic: t\nlanguage: any\n---\n## Long\n{words}\n"
    )
    chunks = parse_document(tmp_path / "c.md")
    assert len(chunks) > 3 and len({c.id for c in chunks}) == len(chunks)
    assert chunks[0].content.split()[-1] in chunks[1].content  # overlapping windows


# ------------------------------------------------------------------ index and filters
def test_index_has_spec_fields():
    idx = build_index("kb", 1536)
    names = {f.name for f in idx.fields}
    assert {
        "id",
        "content",
        "content_vector",
        "source",
        "topic",
        "language",
        "cwe_id",
        "owasp_id",
        "mandatory",
    } <= names
    vec = next(f for f in idx.fields if f.name == "content_vector")
    assert vec.vector_search_dimensions == 1536


def test_build_filter():
    assert build_filter() is None
    f = build_filter("Python", "cwe-89", "remediation")
    assert (
        f
        == "(language eq 'python' or language eq 'any') and cwe_id/any(c: c eq 'CWE-89') and topic eq 'remediation'"
    )


@pytest.mark.parametrize("bad", ["python' or language ne 'x", "a)b", "x" * 100])
def test_filter_injection_rejected(bad):
    with pytest.raises(ValueError):
        build_filter(language=bad)


# ------------------------------------------------------------------ retrieval with fakes
class FakeSearch:
    """Ranks the real corpus with BM25, standing in for Azure AI Search's keyword side."""

    def __init__(self, chunks):
        self.docs = [c.to_document() for c in chunks]
        self.tf = [Counter(_tok(d["content"] + " " + d["title"])) for d in self.docs]
        self.avg = sum(sum(t.values()) for t in self.tf) / len(self.tf)
        df = Counter(w for t in self.tf for w in t)
        n = len(self.docs)
        self.idf = {w: math.log(1 + (n - c + 0.5) / (c + 0.5)) for w, c in df.items()}
        self.calls = []

    def search(self, search_text, vector_queries=None, filter=None, select=None, top=5):
        self.calls.append({"text": search_text, "vq": vector_queries, "filter": filter, "top": top})
        lang = re.search(r"language eq '(\w+)'", filter or "")
        scored = []
        for d, tf in zip(self.docs, self.tf, strict=True):
            if lang and d["language"] not in (lang.group(1), "any"):
                continue
            size = sum(tf.values())
            s = sum(self.idf.get(w, 0) * tf[w] * 2.2 / (tf[w] + 1.2 * (0.25 + 0.75 * size / self.avg))
                    for w in set(_tok(search_text)))  # fmt: skip
            scored.append((s, d))
        scored.sort(key=lambda x: -x[0])
        return [{**d, "@search.score": s} for s, d in scored[:top]]


def _tok(text):
    stop = {"the", "a", "an", "and", "or", "to", "of", "in", "is", "be", "with", "how", "should", "what", "i",
            "can", "do", "it", "for", "from", "under", "our", "are", "which", "used"}  # fmt: skip
    return [w for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in stop and len(w) > 1]


@pytest.fixture(scope="module")
def fake(corpus):
    return FakeSearch(corpus)


def test_retrieve_builds_hybrid_query(fake):
    s = Settings(_env_file=None)
    out = retrieve("safe SQL in Python", language="python", k=50, search_client=fake,
                   embed=lambda texts: [[0.0] * 1536 for _ in texts], settings=s)  # fmt: skip
    call = fake.calls[-1]
    assert call["top"] == 10  # k clamped to MAX_K
    assert call["vq"][0].fields == "content_vector" and len(call["vq"][0].vector) == 1536
    assert "language eq 'python'" in call["filter"]
    assert out and isinstance(out[0], Passage) and "SQL" in out[0].content


def test_format_passages_has_citations(fake):
    passages = retrieve(
        "pickle", k=2, use_vector=False, search_client=fake, settings=Settings(_env_file=None)
    )
    text = format_passages(passages)
    assert text.startswith("[1] ") and "(" in text and "CWE-502" in text
    assert format_passages([]).startswith("No relevant")


def test_tool_returns_content_and_artifact(monkeypatch, fake):
    import rag.tool as t

    monkeypatch.setattr(
        t,
        "retrieve",
        lambda q, **kw: retrieve(
            q, k=3, use_vector=False, search_client=fake, settings=Settings(_env_file=None)
        ),
    )
    msg = t.security_knowledge_search.invoke(
        {
            "type": "tool_call",
            "id": "1",
            "name": "security_knowledge_search",
            "args": {"query": "hard-coded secrets"},
        }
    )
    assert "[1]" in msg.content and len(msg.artifact) == 3


def test_eval_questions_answerable_by_keyword_search_alone(fake):
    """Corpus coverage check: even keyword-only BM25 should answer >= 9/10; hybrid in Azure adds vectors."""

    def fn(q, lang, k):
        return retrieve(
            q, language=lang, k=k, use_vector=False, search_client=fake, settings=Settings(_env_file=None)
        )

    outcomes = evaluate(load_questions(), fn, k=5)
    missed = [o.qid for o in outcomes if not o.hit]
    assert len(missed) <= 1, missed
