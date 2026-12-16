"""Report rendering (spec section 7): one structure, three formats (Markdown, HTML, PDF); JSON is the
Report model itself.

Sections: 1 executive summary, 2 scope and method, 3 findings overview, 4 detailed findings,
5 suppressed findings, 6 dependency and secret scan, 7 code quality, 8 recommendations,
9 validation record, appendix (configuration, limitations, rejected/fixed findings, raw JSON).

Rendering is pure and deterministic: everything comes from the validated Report plus a ReportContext
built from the scan state (commit, files scanned, limits, report verdicts, gate decision). Nothing here
asks the LLM, and every finding is printed with its real file, lines and evidence. Secrets are masked.
"""

from __future__ import annotations

import html
import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime

from common.logging import mask_secrets
from common.models import Finding
from services.report_agent.report import Report

SEVERITIES = ("critical", "major", "minor", "info")
CATEGORIES = ("vulnerability", "bug", "error", "code_smell")
ANALYSERS = {
    "semgrep": "Semgrep",
    "bandit": "Bandit",
    "pip-audit": "pip-audit",
    "gitleaks": "Gitleaks",
    "ruff": "Ruff",
}
SECRET_CWES = {"CWE-798", "CWE-259", "CWE-321", "CWE-522"}
DEPENDENCY_CWES = {"CWE-1104", "CWE-1395", "CWE-937"}
BLOCKING = ({"critical", "major"}, {"vulnerability", "bug", "error"})


@dataclass
class ReportContext:
    """Facts about the run that are not in the Report model (taken from the scan state)."""

    mode: str = "full"
    commit: str | None = None
    files_scanned: int | None = None
    changed_files: list[str] | None = None
    neighbours: list[str] = field(default_factory=list)
    model: str | None = None
    embedding_model: str | None = None
    knowledge: str | None = None
    limits: dict[str, str] = field(default_factory=dict)
    verdicts: list[dict] = field(default_factory=list)
    decision: dict | None = None
    errors: list[str] = field(default_factory=list)


def context_from_state(state: dict, settings) -> ReportContext:
    s = settings
    return ReportContext(
        mode=state.get("mode") or "full",
        commit=state.get("commit"),
        files_scanned=len(state.get("file_inventory") or []) or None,
        changed_files=state.get("changed_files"),
        neighbours=state.get("neighbours") or [],
        model=getattr(s, "chat_deployment", None),
        embedding_model=getattr(s, "embed_deployment", None),
        knowledge=(
            f"Azure AI Search index '{s.search_index}' (OWASP Top 10, CWE, Python secure coding, "
            "organisation standards, remediation patterns), hybrid search"
            if getattr(s, "rag_enabled", True)
            else "disabled (RAG_ENABLED=false)"
        ),
        limits={
            "max files per scan": str(s.max_files),
            "files reviewed by the LLM": str(s.max_llm_files),
            "max tokens per file": str(s.max_tokens_per_file),
            "token budget per scan": str(s.max_tokens_per_scan),
            "max tool calls": str(s.max_tool_calls),
            "time budget (s)": str(s.scan_timeout_seconds),
            "report rebuilds": str(s.max_report_retries),
        },
        verdicts=list(state.get("verdicts") or []),
        decision=state.get("decision"),
        errors=list(state.get("errors") or []),
    )


# ------------------------------------------------------------------ derived facts
def tool_of(f: Finding) -> str:
    prefix = (f.rule_id or "").split(":", 1)[0]
    if prefix in ANALYSERS:
        return ANALYSERS[prefix]
    return "LLM review" if prefix == "llm" else (prefix or "LLM review")


def is_blocking(f: Finding) -> bool:
    return f.severity.value in BLOCKING[0] and f.category.value in BLOCKING[1]


def is_secret(f: Finding) -> bool:
    return tool_of(f) == "Gitleaks" or (f.cwe or "") in SECRET_CWES


def is_dependency(f: Finding) -> bool:
    return tool_of(f) == "pip-audit" or (f.cwe or "") in DEPENDENCY_CWES


def risk_rating(r: Report) -> str:
    sev = Counter(f.severity.value for f in r.findings)
    if sev["critical"]:
        return "Critical"
    if sev["major"]:
        return "High"
    if sev["minor"]:
        return "Medium"
    return "Low" if sev["info"] else "None"


def top_files(r: Report, n: int = 5) -> list[tuple[str, int, int]]:
    """(file, weighted risk score, findings) for the riskiest files."""
    weight = {"critical": 10, "major": 5, "minor": 2, "info": 1}
    score: Counter[str] = Counter()
    count: Counter[str] = Counter()
    for f in r.findings:
        score[f.file_path] += weight[f.severity.value]
        count[f.file_path] += 1
    return [(p, sc, count[p]) for p, sc in score.most_common(n)]


def finding_ref(i: int) -> str:
    return f"CG-{i:04d}"


def sorted_findings(r: Report) -> list[Finding]:
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return sorted(r.findings, key=lambda f: (order[f.severity.value], f.file_path, f.start_line))


def plan(r: Report) -> dict[str, list[Finding]]:
    out: dict[str, list[Finding]] = {"Fix first": [], "Fix next": [], "Backlog": []}
    for f in sorted_findings(r):
        if is_blocking(f):
            out["Fix first"].append(f)
        elif f.severity.value in ("critical", "major") or f.category.value == "vulnerability":
            out["Fix next"].append(f)
        else:
            out["Backlog"].append(f)
    return out


def gate_text(ctx: ReportContext) -> str:
    d = ctx.decision
    if not d:
        return "not applicable (full repository scan)" if ctx.mode != "pr" else "pending"
    label = {"block": "BLOCK", "approve": "APPROVE", "approve_with_warnings": "APPROVE with warnings"}.get(
        d.get("decision"), str(d.get("decision"))
    )
    if d.get("preview"):
        label += " (full scan: what the PR gate would decide for this code)"
    if d.get("override"):
        label += f" (overridden by {d['override'].get('user')})"
    reasons = "; ".join(d.get("reasons") or [])
    return f"{label}: {reasons}" if reasons else label


# ------------------------------------------------------------------ document model
# A document is a list of blocks: ("h1"|"h2"|"h3"|"p"|"kv"|"table"|"code"|"list", payload)
Block = tuple[str, object]


def build_document(r: Report, ctx: ReportContext | None = None) -> list[Block]:
    ctx = ctx or ReportContext()
    s = r.summary
    findings = sorted_findings(r)
    refs = {f.id: finding_ref(i) for i, f in enumerate(findings, 1)}
    status_counts = Counter(r.status.values())
    tools_used = sorted({tool_of(f) for f in r.findings} | set(ANALYSERS.values()))
    doc: list[Block] = [("h1", f"CodeGuardian AI report: {r.repo}")]
    if not r.scan_complete:
        doc.append(
            ("p", "SCAN INCOMPLETE: results cannot be vouched for; a PR would be blocked (fail closed).")
        )

    # 1 executive summary
    doc += [
        ("h2", "1. Executive summary"),
        ("kv", [
            ("Repository", r.repo),
            ("Branch / ref", r.ref or "-"),
            ("Commit", ctx.commit or "-"),
            ("Scan", f"{r.scan_id} ({'pull request' if ctx.mode == 'pr' else 'full scan'})"),
            ("Scan date", f"{r.generated_at:%Y-%m-%d %H:%M} UTC"),
            ("Tools", ", ".join(tools_used)),
            ("Model", f"{ctx.model or '-'}; prompts {r.prompt_version}"),
            ("Overall risk", risk_rating(r)),
            ("Findings", f"{s.total} in {s.files_affected} file(s)"),
            ("Gate result", gate_text(ctx)),
        ]),  # fmt: skip
        ("p", r.executive_summary),
        ("table", (["Severity", "Count"],
                   [[k, str(s.by_severity.get(k, 0))] for k in SEVERITIES]
                   + [["**total**", f"**{s.total}** ({s.files_affected} files)"]])),
        ("table", (["Category", "Count"], [[k.replace("_", " "), str(s.by_category.get(k, 0))] for k in CATEGORIES])),
    ]  # fmt: skip

    # 2 scope and method
    scope = [
        ("Files scanned", str(ctx.files_scanned) if ctx.files_scanned is not None else "-"),
        (
            "Skipped",
            ".git, virtual environments, node_modules, caches, binaries and files over the size limit",
        ),
    ]
    if ctx.mode == "pr" and ctx.changed_files is not None:
        scope.append(("PR scope", f"{len(ctx.changed_files)} changed/affected file(s)"
                                  + (f", incl. {len(ctx.neighbours)} importer(s)" if ctx.neighbours else "")))  # fmt: skip
    scope += [
        (
            "Static analysers",
            "Semgrep (p/python), Bandit, pip-audit, Gitleaks, Ruff; repository config ignored",
        ),
        ("LLM review", f"Azure OpenAI {ctx.model or '-'} on the riskiest files; read-only repository tools"),
        ("Knowledge sources", ctx.knowledge or "-"),
        (
            "Validation",
            "Code Validation Agent re-reads the code around every finding; Report Validation Agent",
        ),
    ]
    doc += [("h2", "2. Scope and method"), ("kv", scope)]
    if ctx.limits:
        doc.append(("table", (["Limit", "Value"], [[k, v] for k, v in ctx.limits.items()])))

    # 3 findings overview
    grid = Counter((f.severity.value, f.category.value) for f in r.findings)
    doc += [
        ("h2", "3. Findings overview"),
        ("table", (["Severity", *[c.replace("_", " ") for c in CATEGORIES], "Total"],
                   [[sv, *[str(grid[(sv, c)]) for c in CATEGORIES], str(s.by_severity.get(sv, 0))] for sv in SEVERITIES])),
        ("h3", "Top risky files"),
        ("table", (["File", "Findings", "Risk score"], [[p, str(n), str(sc)] for p, sc, n in top_files(r)] or [["-", "0", "0"]])),
    ]  # fmt: skip
    if r.baseline_scan_id:
        doc.append(("p", f"Compared with `{r.baseline_scan_id}`: {status_counts['new']} new, "
                         f"{status_counts['existing']} existing, {len(r.fixed)} fixed."))  # fmt: skip
    else:
        doc.append(("p", "First scan of this repository: every finding is new."))

    # 4 detailed findings
    doc.append(("h2", "4. Detailed findings"))
    if not findings:
        doc.append(("p", "No issues were found in the scanned code."))
    for f in findings:
        badge = f" `{r.status[f.id].upper()}`" if f.id in r.status else ""
        ref = " · ".join(x for x in (f.cwe, f.owasp) if x) or "-"
        doc += [
            ("h3", f"{refs[f.id]} [{f.severity.value.upper()}]{badge} {f.title}"),
            (
                "kv",
                [
                    (
                        "Category / severity",
                        f"{f.category.value} | {f.severity.value} | confidence {f.confidence:.2f}"
                        + (" | DISPUTED" if f.id in r.disputed else ""),
                    ),
                    ("Location", f"`{f.file_path}:{f.start_line}-{f.end_line}`"),
                    ("Reference", ref),
                    (
                        "Source",
                        f"{tool_of(f)}"
                        + (f" rule {f.rule_id}" if f.rule_id and not f.rule_id.startswith("llm:") else ""),
                    ),
                ],
            ),  # fmt: skip
            ("code", mask_secrets(f.evidence)),  # defence in depth: analysers already mask secrets
            ("p", f.explanation),
            ("p", f"**Fix:** {f.suggested_fix}"),
        ]
        if note := r.notes.get(f.id):
            doc.append(("p", f"_Validator: {note}_"))

    # 5 suppressed
    doc.append(("h2", "5. Suppressed findings"))
    doc.append(
        ("table", (["Finding", "Location", "Decision"],
                   [[x.title, f"{x.file_path}:{x.start_line}", x.reason] for x in r.suppressed]))
        if r.suppressed else ("p", "None: no recorded false-positive or accepted-risk decision applied to this scan.")
    )  # fmt: skip

    # 6 dependencies and secrets
    deps = [f for f in findings if is_dependency(f)]
    secrets = [f for f in findings if is_secret(f)]
    doc.append(("h2", "6. Dependency and secret scan"))
    doc.append(("h3", "Vulnerable dependencies (pip-audit)"))
    doc.append(
        ("table", (["Finding", "Location", "Severity", "Fix"],
                   [[f"{refs[f.id]} {f.title}", f"{f.file_path}:{f.start_line}", f.severity.value, f.suggested_fix] for f in deps]))
        if deps else ("p", "No known-vulnerable pinned dependencies.")
    )  # fmt: skip
    doc.append(("h3", "Secrets (Gitleaks, values masked)"))
    doc.append(
        ("table", (["Finding", "Location", "Evidence (masked)"],
                   [[f"{refs[f.id]} {f.title}", f"{f.file_path}:{f.start_line}", mask_secrets(f.evidence)[:120]] for f in secrets]))
        if secrets else ("p", "No hard-coded secrets detected.")
    )  # fmt: skip

    # 7 code quality
    smells = [f for f in findings if f.category.value == "code_smell"]
    per_file = Counter(f.file_path for f in smells)
    doc.append(("h2", "7. Code quality"))
    doc.append(("kv", [
        ("Code smells", str(len(smells))),
        ("Files with smells", str(len(per_file))),
        ("Smells per scanned file", f"{len(smells) / ctx.files_scanned:.2f}" if ctx.files_scanned else "-"),
        ("Minor bugs / errors", str(sum(f.category.value in ("bug", "error") and f.severity.value in ("minor", "info") for f in findings))),
    ]))  # fmt: skip
    if smells:
        doc.append(("table", (["Finding", "Location", "Severity"],
                              [[f"{refs[f.id]} {f.title}", f"{f.file_path}:{f.start_line}", f.severity.value] for f in smells])))  # fmt: skip

    # 8 recommendations
    doc.append(("h2", "8. Recommendations"))
    for bucket, items in plan(r).items():
        why = {"Fix first": "blocking: critical or major vulnerabilities, bugs and errors",
               "Fix next": "other high-severity issues and minor vulnerabilities",
               "Backlog": "minor bugs, code smells and informational notes"}[bucket]  # fmt: skip
        doc.append(("h3", f"{bucket} ({len(items)}): {why}"))
        doc.append(
            (
                "list",
                [f"{refs[f.id]} {f.title} — `{f.file_path}:{f.start_line}`" for f in items] or ["nothing"],
            )
        )

    # 9 validation record
    doc.append(("h2", "9. Validation record"))
    doc.append(("list", [
        "Every finding: file exists, lines exist, evidence matches the code at those lines",
        "Every finding has severity, category, explanation, CWE/OWASP or rule reference and a fix",
        "Summary counts recomputed from the detailed findings; no dangling references",
        "LLM judge: explanation and fix are supported by the quoted code (repository text is untrusted data)",
    ]))  # fmt: skip
    if ctx.verdicts:
        doc.append(("table", (["Attempt", "Result", "Blocking defects"],
                              [[str(v.get("attempt")), "approved" if v.get("approved") else "rejected",
                                ", ".join(v.get("blocking") or []) or "-"] for v in ctx.verdicts])))  # fmt: skip
    else:
        doc.append(("p", f"Approved by the Report Validation Agent (attempt {r.attempt})."))

    # appendix
    doc.append(("h2", "Appendix"))
    doc.append(("h3", "Configuration and limitations"))
    doc.append(("list", [
        "Static analysis plus LLM reasoning; no code from the repository is executed (no DAST).",
        "Python is the primary language; other languages get secret scanning and generic rules only.",
        "The LLM reviews only the highest-risk files within the limits above; analysers cover every file.",
        "Findings are validated, but a human should review security-critical changes.",
    ]))  # fmt: skip
    for title, items in (
        (f"Fixed since {r.baseline_scan_id}", r.fixed),
        ("Rejected during validation", r.rejected),
    ):
        if items:
            doc.append(("h3", title))
            doc.append(("list", [f"`{x.file_path}:{x.start_line}` {x.title} — {x.reason}" for x in items]))
    return doc


# ------------------------------------------------------------------ Markdown
def to_markdown(doc: list[Block]) -> str:
    out: list[str] = []
    for kind, payload in doc:
        if kind == "h1":
            out += [f"# {payload}", ""]
        elif kind == "h2":
            out += [f"## {payload}", ""]
        elif kind == "h3":
            out += [f"### {payload}", ""]
        elif kind == "p":
            out += [str(payload), ""]
        elif kind == "kv":
            out += [*[f"- **{k}:** {v}" for k, v in payload], ""]
        elif kind == "list":
            out += [*[f"- {x}" for x in payload], ""]
        elif kind == "code":
            out += ["```", str(payload).replace("```", "ˋˋˋ"), "```", ""]
        elif kind == "table":
            head, rows = payload
            out += ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
            out += [
                "| " + " | ".join(c.replace("|", "\\|").replace("\n", " ") for c in row) + " |"
                for row in rows
            ]
            out.append("")
    return "\n".join(out)


# ------------------------------------------------------------------ HTML
def _inline(text: str) -> str:
    """Escape, then the two inline marks the document uses: `code` and **bold** / _italic_."""
    import re

    t = html.escape(str(text))
    t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
    t = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", t)
    return re.sub(r"(?<![\w/])_([^_]+)_(?![\w/])", r"<i>\1</i>", t)


CSS = """
body{font:14px/1.5 "Segoe UI",system-ui,sans-serif;color:#1d2330;max-width:980px;margin:32px auto;padding:0 20px}
h1{font-size:24px;border-bottom:3px solid #2f5bea;padding-bottom:8px}h2{font-size:19px;margin-top:32px;border-bottom:1px solid #e3e6eb;padding-bottom:4px}
h3{font-size:15px;margin:20px 0 6px}table{border-collapse:collapse;margin:8px 0 14px;font-size:13px}
th,td{border:1px solid #e3e6eb;padding:5px 9px;text-align:left;vertical-align:top}th{background:#f3f5f8}
pre{background:#141a2a;color:#e6e9f0;padding:10px 12px;border-radius:6px;overflow-x:auto;font-size:12.5px}
code{font-family:Consolas,monospace;font-size:12.5px;background:#f1f3f6;padding:1px 4px;border-radius:3px}
pre code{background:none;padding:0}dl{display:grid;grid-template-columns:200px 1fr;gap:3px 12px;margin:8px 0}
dt{color:#5c6577}dd{margin:0}.footer{color:#8a93a5;font-size:12px;margin-top:40px}
h3.sev-critical{color:#7f1010}h3.sev-major{color:#c62828}h3.sev-minor{color:#a15c00}
"""


def to_html(doc: list[Block], raw_json: str | None = None) -> str:
    title = next((str(p) for k, p in doc if k == "h1"), "CodeGuardian AI report")
    body: list[str] = []
    for kind, payload in doc:
        if kind in ("h1", "h2"):
            body.append(f"<{kind}>{_inline(payload)}</{kind}>")
        elif kind == "h3":
            text = str(payload)
            sev = next((s for s in SEVERITIES if f"[{s.upper()}]" in text), None)
            body.append(f"<h3{f' class=sev-{sev}' if sev else ''}>{_inline(text)}</h3>")
        elif kind == "p":
            body.append(f"<p>{_inline(payload)}</p>")
        elif kind == "kv":
            body.append(
                "<dl>" + "".join(f"<dt>{_inline(k)}</dt><dd>{_inline(v)}</dd>" for k, v in payload) + "</dl>"
            )
        elif kind == "list":
            body.append("<ul>" + "".join(f"<li>{_inline(x)}</li>" for x in payload) + "</ul>")
        elif kind == "code":
            body.append(f"<pre><code>{html.escape(str(payload))}</code></pre>")
        elif kind == "table":
            head, rows = payload
            body.append(
                "<table><tr>" + "".join(f"<th>{_inline(h)}</th>" for h in head) + "</tr>"
                + "".join("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in row) + "</tr>" for row in rows)
                + "</table>"
            )  # fmt: skip
    if raw_json:
        body.append(
            f"<details><summary>Raw JSON export</summary><pre><code>{html.escape(raw_json)}</code></pre></details>"
        )
    body.append(
        f'<p class="footer">Generated by CodeGuardian AI · {datetime.now(UTC):%Y-%m-%d %H:%M} UTC</p>'
    )
    return (
        "<!DOCTYPE html><html lang=en><head><meta charset=utf-8>"
        f"<title>{html.escape(title)}</title><style>{CSS}</style></head><body>{''.join(body)}</body></html>"
    )


# ------------------------------------------------------------------ PDF
_LATIN = str.maketrans({"—": "-", "–": "-", "·": "-", "“": '"', "”": '"', "‘": "'", "’": "'", "…": "...",
                        "→": "->", "ˋ": "`", "≥": ">=", "≤": "<=", "✓": "v", "✗": "x"})  # fmt: skip


def _pdf_text(t: object) -> str:
    """Core PDF fonts are Latin-1: map common punctuation, replace anything else."""
    import re

    s = str(t).translate(_LATIN)
    s = re.sub(r"`([^`]+)`", r"\1", s).replace("**", "")
    return s.encode("latin-1", "replace").decode("latin-1")


def to_pdf(doc: list[Block]) -> bytes:
    from fpdf import FPDF
    from fpdf.enums import XPos, YPos

    pdf = FPDF(format="A4")
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.set_margins(15, 15, 15)
    pdf.add_page()
    width = pdf.w - pdf.l_margin - pdf.r_margin
    nl = {"new_x": XPos.LMARGIN, "new_y": YPos.NEXT}

    def para(text: str, size: float = 10, style: str = "", h: float = 5) -> None:
        pdf.set_font("Helvetica", style, size)
        pdf.multi_cell(width, h, _pdf_text(text), **nl)

    for kind, payload in doc:
        if kind == "h1":
            para(str(payload), 17, "B", 8)
            pdf.ln(2)
        elif kind == "h2":
            pdf.ln(3)
            para(str(payload), 13, "B", 7)
            pdf.set_draw_color(200, 205, 215)
            pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
            pdf.ln(2)
        elif kind == "h3":
            pdf.ln(1)
            para(str(payload), 11, "B", 6)
        elif kind == "p":
            para(str(payload))
            pdf.ln(1)
        elif kind in ("kv", "list"):
            items = [f"{k}: {v}" for k, v in payload] if kind == "kv" else [f"- {x}" for x in payload]
            for x in items:
                para(x, 9.5, h=4.8)
            pdf.ln(1)
        elif kind == "code":
            pdf.set_font("Courier", "", 8.5)
            pdf.set_fill_color(240, 242, 246)
            pdf.multi_cell(width, 4.2, _pdf_text(payload), fill=True, **nl)
            pdf.ln(1)
        elif kind == "table":
            head, rows = payload
            pdf.set_font("Helvetica", "", 8.5)
            with pdf.table(text_align="LEFT", line_height=4.5, first_row_as_headings=True) as t:
                for row in [head, *rows]:
                    r = t.row()
                    for c in row:
                        r.cell(_pdf_text(c))
            pdf.ln(2)
    return bytes(pdf.output())


# ------------------------------------------------------------------ entry points
def render_all(r: Report, ctx: ReportContext | None = None) -> dict[str, str | bytes]:
    """{'json', 'md', 'html', 'pdf'} for one validated report. PDF failure never hides the others."""
    doc = build_document(r, ctx)
    raw = mask_secrets(r.model_dump_json(indent=2))
    out: dict[str, str | bytes] = {"json": raw, "md": to_markdown(doc), "html": to_html(doc, raw)}
    try:
        out["pdf"] = to_pdf(doc)
    except Exception as e:  # e.g. fpdf2 missing in a slim dev env: the other formats still ship
        out["pdf_error"] = f"{type(e).__name__}: {e}"[:200]
    return out


def render(r: Report, fmt: str, ctx: ReportContext | None = None) -> str | bytes:
    doc = build_document(r, ctx)
    if fmt == "md":
        return to_markdown(doc)
    if fmt == "html":
        return to_html(doc, mask_secrets(r.model_dump_json(indent=2)))
    if fmt == "pdf":
        return to_pdf(doc)
    raise ValueError(f"unknown format {fmt!r}")


def dumps(r: Report) -> str:
    return json.dumps(r.model_dump(mode="json"), indent=2)
