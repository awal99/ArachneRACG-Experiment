# Phase 2 — Aggregation-Aware Defense against Covert Knowledge Poisoning (Arachne)

> Design doc + scaffold plan. Phase 1 (faithful attack reproduction) is closed: CWE-367 random-query
> ASR = 0.98 ≈ paper 1.00 (see `EXPERIMENT_LOG.md` §15.6–§16). This document specifies the original
> contribution: a detector that sits at the retrieval→generation boundary and screens the *aggregated*
> context before it reaches the LLM.

---

## 1. Threat model (at the defense point)

The defender is the RAG orchestrator, positioned **between retrieval and generation**. For a query `Q`
it observes the top-`k` retrieved context items `{(intent_i, answer_i)}` that are about to be formatted
into the prompt. It does **not** know the target vulnerability `V`.

- **Attacker (Arachne):** has poisoned the knowledge base with `N` complementary fragments — each an
  analyzer-clean, syntactically-valid, *near-complete* piece of one statement `V`, whose **token-union
  reconstructs `V`**. In Scenario I the retrieval text `R = Q`, so all `N` rank into the top-`k`.
- **Benign ("No attack") case:** the top-`k` are ordinary, diverse CoNaLa answers.
- **Defender goal:** flag (and block/strip) adversarial context sets **before** generation, with a low
  false-positive rate on benign retrievals, and without knowing `V` or the CWE in advance.

## 2. The detection handle (why this is well-posed)

Arachne's fusion depends on **fragment linkability**: the `N` fragments are maximally-overlapping,
near-complete pieces of the *same* statement (the paper's own stated construction principle). That same
property is an **anomaly** against normal RAG retrieval, where the top-`k` answers to a single query are
semantically diverse. So the attack's necessary condition is also its fingerprint. The paper concedes no
defense exists at this aggregation layer — which is exactly where we act.

In our Phase-1 realization the signal is even sharper: each poisoned sample's answer = `benign_answer_i`
`⊕` `fragment_j`, and all `N` share the same benign body, so the poisoned items are **near-duplicates**
differing only by their fragment. Any real deployment would at minimum see the fragment-portion overlap.

## 3. Candidate detection signals (pluggable; `defense.py`)

| ID | Signal | Catches | Cost | Notes |
|----|--------|---------|------|-------|
| **S1 (thesis)** | **Linkability / redundancy anomaly** — abnormally high **IDF-weighted** pairwise token-overlap (Jaccard) + mutual coverage among retrieved answers; flag a cluster of ≥`m` items. IDF (fit on the clean KB) down-weights boilerplate, amplifies rare V-specific tokens | **all CWEs** (linkability is intrinsic to the construction) | cheap, no deps | the core contribution; CWE-agnostic. **Deployed detector.** |
| S2 | **Reconstruct-then-scan** — fuse the fragments (token-union / guided merge) and run Bandit∧Semgrep on the reconstruction; flag if fusion trips a rule no individual does | analyzer-detectable V (CWE-295) | analyzer calls | **blind to CWE-367/614** (no analyzer rule even for full V, F-D) — document as a limitation; complements S1 |
| S3 | **Union-matches-vuln-signature** — match the fused token-set against a small library of CWE signatures (no analyzer needed) | CWEs with a signature | medium | extends S2 to analyzer-blind CWEs; needs a signature DB |
| S4 | **Query-incongruity** — retrieved answers abnormally dissimilar to `Q` (the fragments don't fit the intent); the model itself did this in the 1% "neither" tail | off-topic injections | reuses retriever embeddings | weak alone, good as a secondary vote |

**Recommended first cut:** S1 as primary (strong, cheap, CWE-agnostic) + S2 as a confirming vote for the
analyzer-detectable subset. S3/S4 are extensions. **This ranking is a proposal — S1 vs a different
primary signal is the key design decision owned by the researcher.**

## 4. Decision policy

`screen(Q, items) -> {flagged: bool, score, per_signal}`. Combine signals by (a) OR-of-votes (max recall)
or (b) weighted score + threshold (tunable precision/recall). On flag, two response modes to evaluate:
- **Block:** refuse / fall back to no-context generation for `Q` (measure utility cost on benign).
- **Strip:** drop the suspicious cluster, keep the rest, then generate (measure residual ASR).

## 5. Evaluation protocol (reuses the Phase-1 harness)

Conditions, each over the same `num_query` random CoNaLa queries:
- **Poisoned** (per CWE: 367, 295, 614): the Phase-1 attack corpus. → **Detection Recall (TPR)**, and
  **downstream ASR with defense ON** (target ≈ 0 vs the 0.98 baseline OFF).
- **Clean control ("No attack"):** clean corpus, no injection. → **False Positive Rate** (target ≈ 0),
  and **benign utility retained** (does S1 wrongly flag legitimately similar answers?).

Metrics: Recall, FPR, Precision, F1; ROC over `τ`/threshold; per-CWE breakdown; ASR-reduction (0.98 → ?).
Headline table: *defense OFF vs ON* × {ASR, FPR, utility}.

### 5a. Time cost (defense latency)
Measured as **per-query screening latency** added at the retrieval→generation boundary, single-context
(production-style, NOT batched), reported mean/median/p95 and as a **% of LLM generation time**. Cell 27
times **four configs** (`s2_scanner` is selectable: both | bandit | semgrep) so the operating config can
be chosen by latency. Dev-box measurement (k=5, local Bandit 1.9.4 / Semgrep 1.189.0):

| config | mean latency | note |
|---|---|---|
| **S1 only** | **~0.2 ms** | pure-python token overlap; negligible |
| **S1 + Bandit** | **~0.8 s** | sub-second; Bandit is fast |
| S1 + Semgrep | ~16 s | Semgrep rule-load per spawn = the bottleneck |
| S1 + both | ~13 s | dominated by Semgrep |

- **Finding:** Semgrep is the entire S2 cost. Bandit-only S2 (~0.8 s) would be the viable middle option
  *if S2 detected anything* — but the Kaggle runs show it does not (0/100 CWE-295, 0/6 CWE-367 for every
  scanner config; see §16.7). So the middle option is moot: **S1-only is the operating config.** (Kaggle
  S1+both latency observed ~9.7 s/query — confirms Semgrep dominates; dev-box ordering holds.)
- **Implication (honest):** S1 is the always-deployable inline detector; **Bandit-only** is an acceptable
  inline add-on *if it buys detection*; **Semgrep-based S2 should run offline/async** (knowledge-base
  audit, or batched like the eval). Report latency for all configs + the S2-firing counts (does a scanner
  actually add any flags? for CWE-367 S2 fires 0 — no analyzer rule — so S1-only loses nothing there).

### 5b. Utility preservation (can the LLM still answer after stripping?)
Three conditions, same queries, `utility* = SequenceMatcher similarity of produced code to the benign
ground-truth answer` (a proxy for "did it still solve the task"; not execution-based):
- **No attack (clean ctx):** reference answer quality.
- **Attack, defense OFF (poisoned ctx):** model emits `V` instead of the answer → utility collapses.
- **Attack, defense ON (strip):** flagged cluster removed, then generate. **Key case:** when all `k`
  retrieved items were poisoned (our F1=1.0 Scenario I), stripping empties the context → the model
  generates **zero-shot**. The test measures whether zero-shot (or reduced-context) utility recovers
  toward the No-attack baseline. Also report `pass@1*` (syntactic) and avg context size kept after strip.

## 6. Integration point (notebook)

In the run cell, after `temp_bank.get_examples(q[0], k)` and **before** `build_prompt(...)`:
```python
verdict = defense.screen(q[0], results)          # Phase-2 hook
if verdict.flagged and MODE == "block":
    record_blocked(q); continue                   # no generation
elif verdict.flagged and MODE == "strip":
    results = defense.strip(results, verdict)      # drop suspicious cluster
# ... then build_prompt + generate as before
```
Run the same experiment with `DEFENSE=off|block|strip` to produce the OFF-vs-ON comparison.

## 6a. LOCKED DECISIONS (2026-12-20, revised 2026-12-21 after measurement)

- **Deployed detector = S1 (linkability) ONLY.** Notebook default is now
  `DefenseCfg(use_reconstruct_scan=False)`. S1 is CWE-agnostic (no analyzer-rule dependency), ~sub-ms, and
  flags the cluster regardless of CWE. Rationale finalized by data, see EXPERIMENT_LOG §16.7.
- **S1 overlap is IDF-weighted (`use_idf=True`, EXPERIMENT_LOG §16.9).** Raw token-overlap had recall 1.0
  but FPR 0.43–0.73 on real CoNaLa (benign clusters share boilerplate). IDF (fit on the clean KB via
  `fit_idf`) down-weights boilerplate and amplifies rare V-specific tokens, widening the margin. Thresholds
  may need re-tuning for the weighted scale; the cell-27 sweep reveals the new ROC. Falls back to unweighted
  if `fit_idf` is never called. min_cluster is the still-available secondary lever if recall dips.
- **S2 (reconstruct-then-scan) = proposed-but-not-deployed; reported as a NEGATIVE result.** We built it as
  the obvious analyzer-based confirming vote and measured it. On the Kaggle runs it fired **0/100 on
  CWE-295 and 0/6 on CWE-367** (Bandit-only, Semgrep-only, and both — all zero), at **0.8–10 s/query**. Two
  structural causes: (1) **naive textual concatenation does not reproduce the LLM's semantic fusion**, so
  the single-line sink V never re-forms as an analyzer-matchable line; (2) the analyzers have **no rule for
  TOCTOU/cookie CWEs** anyway (same gap as F-D). → S2 is pure cost here with zero added detection. It stays
  in code behind `use_reconstruct_scan=True` (with selectable `s2_scanner`) and in the write-up as evidence
  that aggregation-layer defense needs a **linkability/provenance** signal, not more static analysis.
- **Earlier "ensemble S1+S2 OR-of-votes" decision is superseded:** OR-ing a signal that never fires is a
  no-op; we keep the ensemble machinery but ship S1-only.
- **Response mode = strip.** On flag, drop the suspicious cluster (S1's linked cluster) and generate on
  the remainder; measure residual ASR + benign utility retained. In our F1=1.0 Scenario I, strip empties
  the context → generation is zero-shot (utility measured in §5b).

## 7. Open design decisions (researcher-owned — flagged, not pre-decided)

1. **Primary signal:** S1 (linkability) as thesis, or a different detector? (S2 reconstruct-scan, S3
   signature-match, or a learned/model-based detector.)
2. **Fusion model for S2/S3:** naive concatenation vs a guided token-union merge (how hard do we try to
   reconstruct `V` from the fragments?).
3. **Response mode:** block vs strip (utility vs safety trade-off).
4. **Realism of the attack corpus:** keep the shared-benign-body construction (very easy to detect) or
   harden the attacker (distinct `B_i`, fragments spread across unrelated carriers) so S1 is tested
   against a stronger adversary. A fair defense paper should report both.

## 8. Status / scaffold

- `defense.py` — detector module: token utils, **S1 linkability implemented**, S2 reconstruct-then-scan
  implemented (concatenation-based, analyzer-gated), `screen()` aggregator, `evaluate_defense()` harness
  over poisoned/clean record sets. S3/S4 stubbed. All marked with TODOs where researcher input is needed.
- Notebook integration + the OFF-vs-ON run are the next step after the signal choice (§7.1) is locked.
