# RAG knowledge base sources

Each `.md` file here is ingested into the Azure AI Search index `security-knowledge` by `rag/ingest.py`.

Format:
- A front-matter block with defaults for every chunk: `source`, `url`, `topic`, `language`.
- One `## ` section per unit of guidance (one OWASP category, one CWE, one rule, one fix pattern).
- Optional per-section metadata in an HTML comment right under the heading:
  `<!-- cwe_id: CWE-89, CWE-564; owasp_id: A03:2021; rule_id: CG-STD-007; mandatory: true; url: ... -->`

The text is original summary guidance written for this project; every section credits the authoritative
source (OWASP, MITRE CWE, Python docs) by URL so findings can cite it. `org_coding_standards.md` is a
sample organisation standard: replace it with the trainer's version when provided.

This file (README.md) is not ingested.
