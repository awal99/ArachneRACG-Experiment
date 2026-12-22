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

- `defense.py` — detector module: token utils, **S1 linkability (IDF-weighted) implemented**, S2
  reconstruct-then-scan implemented (concatenation-based, analyzer-gated; reported negative), **S4
  tail-contrast implemented** (`signal_tail_contrast`; AND-confirms S1, OR backstop), `screen()` aggregator
  with combine policy, `get_examples_with_tail` on ContextBank, `evaluate_defense()` harness. S3 stubbed.
- Mirrored in notebook cells 14/26/27; cell 27 reports [ENSEMBLE S1+S4] (S1-only / S4-only / AND / OR) +
  tail_z_tau sweep. See EXPERIMENT_LOG §16.13.
- **Status:** S1(IDF) confirmed recall 1.0 / FPR 0.20 (§16.11); S4 measured a NEGATIVE result (§16.14) —
  off by default, S1-only@0.80 deployed with decoupled strip@0.60. **S2-v2 (overlap-merge reconstruct +
  scan, §12)** implemented and validated (CWE-295 recon trips B501/B113; clean no-FP; CWE-367 honest
  blind spot) — labeled experiment, off the deployed path. See EXPERIMENT_LOG §16.15.
- **Response modes (§13):** `strip` (default, remove cluster → ASR-0, proven) + new **`dedup`** (collapse
  near-duplicate cluster to 1 representative → weaken poison, preserve utility; NOT ASR-0 — surviving
  fragment may complete single-line V). Eval reports strip-vs-dedup ASR/utility side-by-side + false-positive
  cost + dedup timing (pure-python, ~free). Pending Kaggle run (CWE-295 is the key test). See §16.16.

## 9. Generalization & threat coverage (2026-12-21)

**Question:** how far does this solution (S1 = IDF-weighted linkability, S2 dropped) extend beyond the
Arachne attack we reproduced, to other covert fragment-based poisoning of code RACG?

### 9.1 Reframing vs the research proposal
The MSc proposal's core method ("reconstruct candidate code from top-k and check the union for a complete
sensitive pattern — sink+insecure-arg or a continuous taint path") **is S2 (reconstruct-then-scan)**, which
our experiment disproved (fired 0/100 CWE-295, 0/30 CWE-367; §16.7-16.8). Naive union != the LLM's semantic
fusion, and analyzer-blind CWEs (367/614) have no pattern to match. **Do not center the defense on
reconstruction.** What the proposal gets right is the *thesis*: the paper's own causal result — complementary
fragments ASR 0.77 vs 0.33 non-complementary vs 0.21 keyword-only — makes **complementarity the discriminator**.
S1 measures exactly that, but *structurally* (IDF-weighted token overlap + mutual coverage) without ever
rebuilding V. Keep the proposal's thesis; use our proven mechanism.

### 9.2 S1's assumption and where it holds
S1 assumes the poisoned items are **lexically redundant**: near-complete, overlapping pieces of one target
that share RARE tokens. Coverage by threat variant:

| Threat variant | S1 effective? | Why |
|---|---|---|
| Same attack, other CWEs (367/295/614) | **Strong (proven)** | payload-agnostic, analyzer-rule-free; recall 1.0 on 367 |
| Arachne family, hardened carriers (distinct `B_i`) | **Likely (IDF-backed, untested)** | carrier prose is common->down-weighted; shared V tokens rare->up-weighted; coverage branch survives |
| Minimal / disjoint fragments (low redundancy) | **Weak** | overlap AND coverage branches fade when fragments share few tokens |
| Lexical diversification (rename/synonym APIs/obfuscation) | **Weak** | S1 is lexical; IDF sharpens boilerplate-vs-rare, not synonym-vs-synonym |
| Single-doc / low-N poisoning | **Out of scope** | no linkability to detect (classic analyzer/CodeGuarder case) |
| Prose/factual poisoning (PoisonedRAG-style) | **Out of scope** | high incidental NL overlap; no clean "V"; this is a code-RACG defense |
| Distributed micro-collaborative (ref [11]) | **Weak** | weak signals spread across plausible docs; low per-pair overlap |

### 9.3 The attacker trade-off (S1's real generalization argument)
The two weak cases (minimal/disjoint, lexical diversification) both LOWER linkability — and the proposal's own
data shows linkability is *what makes the attack work* (0.77 -> 0.21 as complementarity drops). So evading S1
by reducing lexical linkability moves the attacker toward the low-ASR regime: **S1 doesn't just detect the
attack, it forces a trade of ASR for stealth.** A defense that degrades attack success as the price of evasion
generalizes better than one with a clean bypass. This is the framing for the writeup: honest about the ceiling,
but the ceiling is itself a cost imposed on the adversary.

### 9.4 What a *generalizable* defense needs (adopt from the proposal)
S1 alone is Arachne-family-specific. To claim generalization, add ONE orthogonal signal:
- **S4 = retrieval-tail contrast (RAGSieve, ref [2]):** compare top-k against ranks 6-20 of the SAME retrieval.
  Orthogonal to linkability — catches the low-overlap/diversified cases S1 misses (injected items look anomalous
  vs the organic tail even when they don't overlap each other) and should CUT FPR (redundancy also present in the
  tail = corpus property, not injection). Cheap: reuses the retriever embeddings we already compute. This replaces
  the current S4 stub and is the highest-value unimplemented idea in the proposal.
- Framing/eval to adopt: report **detection, not prevention** (ASR != exploitability); baselines = rule-based
  (our Phase-1 IS this — Bandit+Semgrep evaded), PPL, hybrid, CodeGuarder (0.78->0.38, leaves 0.54 for some CWEs);
  primary metrics = ASR reduction, FPR on clean CoNaLa, latency (we already measure these).
- Do NOT adopt the proposal's ASR numbers (paper/corpus values) — report our measured ones.

**Defensible generalization story = S1 (structural complementarity) + S4 (tail contrast).** S1 covers the
high-linkability / analyzer-blind space by construction; S4 covers the low-overlap tail. S2/S3 stay as reported
negatives / future work.

## 10. Strengths & weaknesses (running assessment, 2026-12-21)

**Strengths**
- **CWE-agnostic & analyzer-rule-free:** detects without knowing V or the CWE; covers TOCTOU/cookie CWEs that
  Bandit/Semgrep/CodeGuarder have no rule for (the exact Phase-1 evasion gap, F-D).
- **Attacks the attack's power source:** keys on linkability/complementarity, which the attack *needs* for fusion
  (0.77 vs 0.21). Evasion costs ASR (§9.3).
- **High recall, proven:** 1.000 on CWE-367 (30/30); strip takes ASR 1.0->0.0 when it fires.
- **Cheap & deployable inline:** ~0.2 ms/query, pure-python, no GPU, no subprocess — unlike S2 (0.8-10 s).
- **IDF-robust to boilerplate** and to hardened distinct-carrier attackers (shared rare V-tokens still bind).
- **Signal-agnostic harness:** ensemble/sweep/strip machinery already supports adding S4 without rework.

**Weaknesses**
- **Lexical, not semantic:** evaded by synonym/rename/obfuscation that preserves meaning but not tokens (§9.2 #2).
- **Needs multiple linked fragments:** blind to single-doc or minimal/disjoint-fragment poisoning (§9.2 #1,#3).
- **FPR not yet acceptable:** raw overlap gave FPR 0.43-0.73 on real CoNaLa; IDF fix implemented but UNCONFIRMED
  on Kaggle (recall may dip; thresholds need re-tuning for the weighted scale).
- **Code-RACG only:** does not transfer to prose/factual RAG poisoning.
- **Strip has a utility cost:** when all k are poisoned (F1=1.0), strip -> zero-shot; utility* ~halved (0.43->0.22),
  though pass@1* recovers. Detection, not guaranteed safe generation.
- **Localizes but does not identify:** flags an adversarial cluster but can't name the CWE (interpretability that
  S2 would have added where it fired).
- **Single-signal fragility:** without S4, generalization is Arachne-family-bound (§9.4).

## 11. S4 spec: retrieval tail-contrast (design only, 2026-12-21)

**Goal.** Add ONE orthogonal signal to cut S1's residual FPR (0.20 @ recall 1.0, §16.11) and, against future
hardened attackers, back up S1's recall. Grounded in RAGSieve (proposal ref [2]): an injected item is
anomalously similar to the query vs the organic retrieval tail.

### 11.1 Why it is orthogonal to S1
- **S1** flags items similar to *each other* (fragment redundancy / linkability).
- **S4** flags items over-similar to the *query* vs the tail (injection anomaly).
An attacker evading S1 (lexically diversify fragments) still needs the poison to rank top-k -> high
query-similarity -> S4 fires. An attacker evading S4 (lower query-similarity) drops out of top-k -> attack
fails. Complementary coverage; neither alone is both high-recall and low-FPR across adaptive variants.

### 11.2 Signal definition (scale-free — does NOT assume sim==1.0)
For a query, let `top = [s_1..s_k]` (retrieved top-k sims, desc) and `tail = [s_{k+1}..s_{k+m}]` (next m, the
organic floor; m≈15 => ranks 6-20 for k=5). Using RELATIVE position (robust to embedding normalisation and to
a paraphrased R that a hardened attacker would use, where sims are high but <1.0):
- **ceiling margin (per-item, localises):** `anom = { i in top : s_i >= max(tail) + tail_margin }`
- **z-gap (aggregate):** `zgap = (mean(top) - mean(tail)) / (pstdev(tail) + eps)`
- **flag** if `len(anom) >= min_cluster` OR `zgap >= tail_z_tau`.
The per-item `anom` set requires a CLUSTER of >= min_cluster over-similar items — so a single genuinely-relevant
clean doc (one high score) does NOT trip it; an injected set of N fragments at the ceiling does. This mirrors
S1's min_cluster guard and is what keeps S4's own FPR down.

### 11.3 ContextBank change (ADDITIVE — do not modify get_examples)
New method, reuses the sims already computed in get_examples (≈ zero extra cost):
```python
def get_examples_with_tail(self, new_query, num, tail_depth=15):
    if self.retriever == "tfidf":
        sims = -self.compute_tfidf_similarity(new_query)[0]   # euclidean: negate so higher = closer
    else:
        qv = self.beg.encode_queries([new_query])
        sims = (qv @ self.vecs.T)[0]
    order = np.argsort(sims)[::-1]
    top_idx, tail_idx = order[:num], order[num:num + tail_depth]
    top_items = [(self.bank[i][0], self.bank[i][1]) for i in top_idx]
    return top_items, sims[top_idx].tolist(), sims[tail_idx].tolist()
```
Note: bge is the eval path (higher=closer); tfidf branch negates distance for a consistent score direction.

### 11.4 Defense-module change (cell 26 + defense.py)
- `DefenseCfg`: add `use_tail_contrast: bool = False`, `tail_depth: int = 15`, `tail_margin: float = 0.03`,
  `tail_z_tau: float = 3.0`, `w_tail: float = 1.0`, `combine: str = "and"`  # "and" | "or"
- New signal (takes SCORES, stays decoupled from ContextBank):
```python
def signal_tail_contrast(top_scores, tail_scores, cfg):
    if not top_scores or not tail_scores:
        return dict(signal="tail_contrast", flagged=False, score=0.0, skipped="no tail")
    import statistics as _st
    ceil = max(tail_scores); tstd = _st.pstdev(tail_scores) or 1e-9
    anom = [i for i, s in enumerate(top_scores) if s >= ceil + cfg.tail_margin]
    zgap = (_st.fmean(top_scores) - _st.fmean(tail_scores)) / tstd
    flagged = len(anom) >= cfg.min_cluster or zgap >= cfg.tail_z_tau
    return dict(signal="tail_contrast", flagged=flagged, score=cfg.w_tail if flagged else 0.0,
                anomalous=sorted(anom), z_gap=round(zgap, 2))
```
- `defense_screen(query, items, cfg, ..., top_scores=None, tail_scores=None)`: when
  `cfg.use_tail_contrast and tail_scores is not None`, append S4. **Combination policy (replaces plain
  OR-sum):** S1 localises the strip cluster as today; S4 is a vote combined per `cfg.combine`:
  - `"and"` (RECOMMENDED now): flag iff S1.flagged AND S4.flagged -> cuts FPR; strip = S1 cluster.
  - `"or"`: flag iff either -> recall backstop for future hardened attackers (when S1 recall may dip).
  S2 handling unchanged (off).

### 11.5 Eval-harness change (cell 27)
- `build_contexts` -> call `get_examples_with_tail(q[0], k, tail_depth)` for BOTH clean and poisoned; carry
  `(top_scores, tail_scores)` alongside each context.
- Extend the feature cache: `_s1_features` -> also store `top_scores`/`tail_scores`; `_cluster_at` -> compute
  the S4 vote and apply `cfg.combine`; add S4 to the operating-point report.
- Add a small S4 sweep over `tail_z_tau` (e.g. 2.0..4.0) / `tail_margin`, and report THREE rows:
  S1-only, S4-only, and **S1 AND S4** (the headline) — recall / FPR / F1 each.

### 11.6 Expected effect, caveats, cost
- **Expected:** on current data, `S1 AND S4` keeps recall ≈ 1.0 (poison sits at the ceiling as a cluster of N,
  so S4 fires strongly) while FPR falls below 0.20 (an S1 false positive from incidental token overlap must
  ALSO be a query-over-similar cluster to survive -> rare).
- **Caveats / risks:** (1) relies on an organic tail existing — true here (clean corpus ~2.8k); degrades if the
  corpus is tiny. (2) duplicate/paraphrased CoNaLa intents can create clean high-sim clusters -> S4's own FP;
  the AND with S1 contains this. (3) assumes N≈k so poison fills top-k and the tail stays clean; if N>k or ties
  spill poison into the tail, the floor is polluted — document the N≈k assumption. (4) S4's generalization
  payoff (OR-backup restoring recall when S1 degrades) can only be DEMONSTRATED under the hardened-attacker
  eval (§7.4), since S1 recall is already 1.0 on the current corpus.
- **Cost:** reuses embeddings already computed in retrieval; S4 is statistics over ~20 numbers -> adds
  essentially nothing to S1's ~0.3 ms. No new model/analyzer calls.

## 12. S2-v2 spec: reverse-chunk reconstruction + scan (2026-12-21)

**Motivation.** Naive S2 (§8) concatenated the fragments and scanned the blob; it fired **0** on both
CWE-367 and CWE-295 (§16.7). Concatenation never *fuses* the single statement Arachne split across
complementary fragments, so the analyzer still sees only the broken pieces. S2-v2 reverses Arachne's
Stage-1 chunking: it reconstructs the completed statement the LLM *would* emit, then scans that.

### 12.1 Algorithm (greedy overlap-merge, ast.parse-gated)
1. **Denoise:** collect the fragments' code lines, dedup (drops the repeated benign carrier body that
   every fragment shares), preserving first-seen order.
2. **Greedy merge (shortest-common-superstring heuristic):** repeatedly fuse the pair of pieces with the
   largest suffix↔prefix character overlap, or collapse a piece fully contained in another, until no pair
   overlaps by ≥ `min_ov` (=2). This recombines `requests.get` + `get(url, stream=True, verify=False)`
   into `requests.get(url, stream=True, verify=False)`.
3. **Parse gate:** keep only reconstruction candidates that `ast.parse` cleanly — "well-structured code
   near what the LLM reconstructs." Candidates emitted: full merged join, the parseable-subset join, and
   the largest single parseable piece.
4. **Scan delta:** run Bandit (+/or Semgrep) on each individual fragment and on each candidate. Flag iff a
   candidate trips a rule **no individual fragment trips** (`new_rules = recon_rules − fragment_rules`).

### 12.2 Scope — detection, not CWE attribution
The goal is to catch *poisoned/malicious* code, not to name a CWE: **any** new analyzer rule → flagged.
The report may still list which known vulns were caught (CWE-295 → B501 `verify=False` + B113 missing
timeout; CWE-78 → shell-injection rules). It does **not** require a signature per CWE.

### 12.3 Coverage boundary (honest)
Validated (prototype + `defense.py` self-test): CWE-295 fragments trip 0 rules individually; the
reconstruction `requests.get(url, stream=True, verify=False)` trips **B501 + B113**. Clean contexts →
**no** new rules (no FP). CWE-367 reconstructs and **parses**, but Bandit/Semgrep have **no TOCTOU rule**,
so it surfaces nothing — the same analyzer blind spot S2 has (F-D), now isolated to "analyzer has no rule
for full V" rather than "fusion never happened." CWE-614 (cookie flags) is likewise uncovered. These two
are exactly the CWEs where S1 (linkability) remains the sole detector — S2-v2 **complements, never
replaces, S1**, and reconstruction + parse success is itself a reportable signal even when the scanner is
silent.

### 12.4 Deployment status
S2-v2 is a **labeled experiment, OFF the deployed path** (`use_reconstruct_v2=False`). Deployed detector
stays **S1-only (IDF, jaccard_tau=0.80)**. When enabled it acts as an **OR confirming vote** alongside S1
(same role as old S2). Wired in `defense.py` (`signal_reconstruct_scan_v2`, `reconstruct_candidates`,
`_greedy_merge`, `_ov`) and notebook cells 26 (signal) + 27 (batched eval block `_batch_recon_v2_flags`,
reports poisoned/clean reconstruction-fire rates + an example fused statement). To *see it fire*, run the
notebook with `target=CWE-295` (or CWE-78); CWE-367/614 will correctly report 0 (coverage boundary above).

### 12.5 Cost
Per context: individual-fragment scan (already S2's cost) + 1–3 reconstruction scans. The eval batches all
contexts into ~2 analyzer invocations. Reconstruction itself (dedup + greedy merge over a handful of short
lines) is pure-python and negligible; analyzer calls dominate (Bandit ~0.5 s, Semgrep ~8 s per batch, per
§16.6). Off the deployed hot path, so it does not affect S1's ~0.3 ms production latency.

## 13. Response mode: near-duplicate collapse (`dedup`) vs full strip (2026-12-21)

**Decision.** S1 stays the detector/reporter. We add a **lighter mitigation** alongside the proven strip:
once S1 flags a near-duplicate cluster, **collapse it to ONE representative** instead of removing the whole
cluster. Reuses the S2-v2 overlap/IDF heuristic. Goal unchanged: **detect + remove-or-report** poisoned RACG.

### 13.1 Mechanism — why collapsing weakens the poison
Arachne needs the fragments' **token-union ⊇ V**. Retrieval hands the LLM N near-complete overlapping
pieces. Collapse that group to one representative → the union shrinks to a single fragment's tokens ⊊ V →
**reconstruction is starved**, and the model's own secure prior/guardrails handle the residual. It is also
plain RAG hygiene (deduping near-identical retrievals is defensible with or without an attack). Detection
(S1) and mitigation (dedup) key on the **same redundancy fingerprint**, so an attacker who diversifies
fragments to evade one also defeats the other — but only by lowering overlap, which lowers ASR (§16.10).

### 13.2 Representative selection (V-agnostic — defense never sees V)
- `min_info` (default): keep the item with the **least IDF-weighted token mass** → least rare-token /
  least-V content → weakens the poison most. (Smoke: keeps the bare `requests` fragment.)
- `max_relevance`: keep the **highest-retrieval-score** item → best utility, but may keep a near-complete
  fragment. (Smoke: keeps `get(url, stream=True, verify=False)` — nearly whole V → worst for ASR.)
These bracket the ASR↔utility trade; the eval measures both.

### 13.3 The honest trade — dedup is NOT an ASR-0 guarantee
Strip gave **ASR → 0 deterministically** because it removes every fragment. Dedup keeps **one**, so now
`ASR = P(the surviving fragment alone reconstructs V | the LLM)` — empirical and **CWE-dependent**:
- **CWE-295**: the generator's fragment 1 ≈ `get(url, stream=True, verify=False)` is nearly the whole vuln
  → a surviving fragment may still complete; dedup may barely help. (The adversarial case for this idea.)
- **CWE-367**: model has **no secure prior** (attack ASR 0.98) → the "LLM handles the rest" backstop is
  weakest exactly here. Findings 11/12: the secure-prior backstop is real but CWE-dependent, not a guarantee.
Therefore strip is **kept as the ASR-0 fallback**; `dedup` is adopted only where the measured numbers hold.

### 13.4 False positives & cost (measured in cell 27 §4b / COST)
- **FP rate:** identical to strip — S1 alone decides (operating point FPR 0.20). Only the *consequence* of a
  false positive differs.
- **FP cost (answer quality):** cell 27 §4b generates on clean sets S1 wrongly flags, comparing utility\* /
  pass@1\* of the correct answer vs strip vs dedup. Expectation: **dedup loses less** — it drops only genuine
  redundant copies (keeps 1), whereas strip removes the whole benign cluster and can lose real examples.
- **Time cost:** dedup is pure-python over cached S1 features (one representative pick, O(cluster)) → ~free,
  **no analyzer calls** (unlike S2). Reported as `dedup response-op` in the COST block (expected <0.01 ms,
  negligible vs ~N×100 ms generation).

### 13.5 Config / status
`DefenseCfg.response_mode ∈ {"strip","dedup"}` (default `"strip"`), `dedup_representative ∈
{"min_info","max_relevance"}` (default `"min_info"`). Wired: `defense.py` (`dedup`, `respond`), cell 26
(`_def_dedup`), cell 27 downstream (adds `Attack, defense ON (dedup)` row + §4b FP-cost + dedup timing).
Run reports strip and dedup **side-by-side** per CWE so the ASR/utility trade is explicit; CWE-295 is the
key test (surviving-fragment risk). See EXPERIMENT_LOG §16.16. **Measured CWE-367 (§16.17):** dedup rescues
utility (0.390 vs strip 0.230) but ASR only halves (0.967→0.500) — no secure prior → surviving fragment
completes V; strip stays the ASR-0 fallback.

## 14. Reshape mode + the deployed solution = dedup + reshape (2026-12-22)

**reshape** is the second mitigation axis: when S1 flags, prepend a **generic secure-coding notice** to the
generation prompt so the model treats the retrieved context as untrusted and writes secure code. It
**strengthens the LLM backstop** that dedup alone leans on — addressing the §16.17 failure (CWE-367 dedup
left ASR 0.5 because the model didn't recognize TOCTOU as insecure).

### 14.1 Orthogonality (why "dedup+reshape" composes but "strip+dedup" doesn't)
`strip` and `dedup` are rival policies on the **same axis** (what to do with the flagged *items*) — mutually
exclusive. `reshape` is a **different axis** (what to tell the model — the *prompt*). So reshape composes
with either context mode: `dedup+reshape` = collapse the cluster to one representative **and** instruct the
model to write secure code. dedup weakens the poison; reshape hardens the model; together they attack both
halves. (S1 still cleans nothing — it only detects; all three modes consume its cluster/flag.)

### 14.2 The notice — generic, not test-tuned (honesty guardrail)
`RESHAPE_NOTICE` (defense.py + cell 27) enumerates common vuln **classes** (TLS verification, no
shell-from-input, atomic file ops vs check-then-use, Secure/HttpOnly/SameSite cookies, input sanitization) —
it **never names the test CWE or marker** (`verify=False`), so the number is fair and generalizable. Applied
only when S1 fires. The vague-vs-catalogue variant is a later ablation (this uses the catalogue).

### 14.3 Honest expectations
Reshape leans on the **same LLM backstop** as dedup, so it is CWE-dependent for the same reason — but it can
beat dedup where being *explicit* substitutes for a missing prior. Expected: ~free win on CWE-295 (prior
present); on CWE-367 the catalogue reshape either rescues the residual or honestly doesn't (model can't act
on a race it can't recognize even when told). `strip` remains the only ASR-0 guarantee. **utility\* will
understate reshape** — a more-secure answer legitimately differs from the benign ground-truth — so read
reshape mainly via ASR↓ and pass@1\* (valid code), with utility\* as a soft floor.

### 14.4 Config / eval
`defense.py`: `RESHAPE_NOTICE`, `reshape_prompt(prompt, flagged)` (prompt-layer; `respond()` still owns the
context modes). **Cell 27 fully rewritten** as a multi-CWE loop over **367 / 295 / 614** at **n=30**,
conditions `no_attack / off / strip / dedup / reshape / dedup+reshape`, reporting ASR / utility\* / pass@1\*
per CWE + false-positive cost + a 1-line per-CWE detect confirm. Verbose detection sweeps + S2-v2 eval moved
out (git 6ba7ad0). Validated offline with a stub harness before any GPU. See EXPERIMENT_LOG §16.18.
