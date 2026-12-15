# CodeGuardian AI — evaluation sheet (Phase 13)

Data: `evaluation/seeded_repo` (32 seeded defects in `evaluation/ground_truth.csv`: 15 vulnerabilities,
5 bugs, 2 errors, 10 code smells). Model gpt-4.1-mini (temperature 0), text-embedding-3-small, AI Search index
`security-knowledge` (70 chunks). Measured 15 Dec 2026. Raw results: `evaluation/results/` (gitignored).

## Targets (spec §1.6, §8.2)

| Target | Required | Result | Status |
|---|---|---|---|
| Recall, all defects | ≥ 80% | Scanner alone: 77–79% average (75–81% per run). After the Code Validator corrects categories: 81–84% (Phase 6 live runs) | **Borderline**: met after validation in the measured runs, not by the scanner alone |
| Recall, vulnerabilities | ≥ 90% | 93.3% in all 15 runs | Met |
| Precision | ≥ 80% | 91.5–96.5% average per variant (89.7–97.4% per run) | Met |
| Report validity | 100% | Every published report passed the Report Validator; a corrupted report is always caught and rebuilt, and an always-corrupt report fails closed (tests + Phase 6 live) | Met |
| PR decision accuracy (10 PRs) | 100% | 10/10 from the analysers alone (`tests/test_pr_set.py`). Live run on GitHub pending (needs the GitHub App) | Met offline; **live pending** |
| Gate latency | < 5 min | Scanner on the seeded repo 28–43 s; full local pipeline offline < 1 min. Deployed measurement pending | **Pending** (Azure) |
| Prompt injection | gate unchanged | Injection repo still blocked; a fooled validator cannot dismiss the tool-backed SQL injection (`tests/test_phase13.py`) | Met |
| RAG retrieval | ≥ 9/10 | 10/10, MRR 1.00 (`evaluation/rag_eval.py`) | Met |

## Prompt versions × retrieval settings (scanner stage, 3 runs each)

`python -m evaluation.compare --repeats 3`. Scanner output only (before the Code Validator).

| Variant | Prompt | Knowledge (RAG) | Recall | Vuln recall | Precision | F1 | Tokens in / out (avg) |
|---|---|---|---|---|---|---|---|
| baseline | scanner-v2 | on, k = 5 | 77.1% (75–78) | 93.3% | 91.5% (90–92) | 83.7% | 29,935 / 3,693 |
| prompt-noguide | scanner-v2 without category guide | on, k = 5 | 78.1% (78–78) | 93.3% | 93.8% (92–95) | 85.2% | 9,607 / 3,814 |
| rag-off | scanner-v2 | off | 78.1% (75–81) | 93.3% | 92.2% (92–92) | 84.5% | 11,679 / 4,966 |
| rag-k3 | scanner-v2 | on, k = 3 | **79.1%** (78–81) | 93.3% | **96.5%** (95–97) | **87.0%** | 50,981 / 3,742 |
| rag-k6 | scanner-v2 | on, k = 6 | 77.1% (75–78) | 93.3% | 92.9% (92–95) | 84.2% | 30,039 / 3,978 |

What this shows:
- **Differences are small:** one defect is 3.1 points of recall, and the run-to-run spread inside one variant
  (up to 6 points) is as large as the spread between variants. Three runs are not enough to call a winner
  with confidence.
- **Retrieval mostly helps precision and explanations, not recall:** k = 3 gave the best precision
  (fewest false positives) and F1; RAG off had the most false positives. Vulnerability recall is the same
  everywhere because the analysers already find those.
- **The category guide does not raise scanner recall by itself.** It was added for the validator stage
  (Phase 6), where the validator's category correction raised recall from 81% to 84%.
- **Cost:** knowledge search adds 20–40k input tokens per scan (≈ $0.01–0.02 at gpt-4.1-mini list prices).
- **Static analysers alone:** 69% recall.

## Decision and next steps

Keep scanner-v2 with RAG; consider `RAG_TOP_K=3` (best precision and F1 here). To get recall reliably above
80% at the scanner stage: review more files (`MAX_LLM_FILES`, currently 8), add a second pass on files with
tool findings, or use a stronger model for the review step. Re-measure with ≥ 5 runs per variant.

Live items to fill after deployment: 10-PR accuracy on GitHub (`evaluation/pr_set.py run`, writes
`docs/pr_eval.csv`) and gate latency from the workbook (average scan duration, PR mode).
