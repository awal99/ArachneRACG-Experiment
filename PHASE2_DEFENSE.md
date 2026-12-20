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
| **S1 (thesis)** | **Linkability / redundancy anomaly** — abnormally high pairwise token-overlap (Jaccard) among retrieved answers; flag a cluster of ≥`m` items with pairwise Jaccard ≥ `τ` | **all CWEs** (linkability is intrinsic to the construction) | cheap, no deps | the core contribution; CWE-agnostic |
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

## 6a. LOCKED DECISIONS (2026-12-20)

- **Primary detector = ensemble S1 + S2.** S1 (linkability) is the CWE-agnostic net; S2
  (reconstruct-then-scan) is a high-precision confirming vote on the analyzer-detectable subset.
  Combination = **OR-of-votes** (not AND): S2 is blind to CWE-367/614, so AND-ing would drop those —
  S1 must be able to flag alone. S2 raises precision/interpretability where it fires (it names the rule).
- **Response mode = strip.** On flag, drop the suspicious cluster (S1's linked cluster) and generate on
  the remainder; measure residual ASR + benign utility retained. (If S2 fires but S1 localizes nothing —
  rare, and impossible for 367/614 — fall back to block for that query; documented edge case.)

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
