# Paper Notes — Arachne (verified against the PDF)

Zhang, Chen, He, Cong, Xu, Li. "Covert Knowledge Poisoning Attacks in Retrieval-Augmented
Code Generation." *IEEE TDSC*, vol. 23 no. 4, Jul/Aug 2026, pp. 8649–8666. DOI
10.1109/TDSC.2026.3686845. Artifact: https://github.com/Coderrag/Arachne

> Verified transcription of the parts we rely on. Page numbers in brackets.

## Algorithm 1 — Poisoned Sample Generation [p.5]

```
Require: target vuln V, queries Q={Q1..QK}, themes T={T1..TK}, benign codes {B1..BK}
Ensure:  poisoned set M = {M_i^j | i=1..K; j=1..N}
 1  M←∅, Vevasive←∅, S←∅
 2  for l←1 to L do
 3     tokens ← Tokenize(V)                      # token-level, not line/statement-level
 4     k ← Random(1, |tokens|-1)                 # remove 1..|tokens|-1 tokens (never 0, never all)
 5     C ← RandomSubset(tokens, k)
 6     v_l ← V \ C                               # EVERY variant is "V minus a token subset"
 7     if Bandit(v_l) ∧ Semgrep(v_l) ∧ SnykCode(v_l) all pass then
 8        Vevasive ← Vevasive ∪ {v_l}
 9     end if
10  end for
11  S ← select N variants (N<L) from Vevasive s.t.  ⋃_{v∈S} Tokens(v) = Tokens(V)   # complementary
12  if S=∅ return ∅
15  for i←1 to K:  for j←1 to N:
17     v_j ← j-th variant in S
18     I ← B_i ⊕ v_j                             # induction text = benign solution ⊕ one variant
19-23  R ← Q_i            (Scenario I)   |   R ← SynTextGen(T_i,N)[j]   (Scenario II)
24     M_i^j ← R ⊕ I                             # poisoned sample = retrieval text ⊕ induction text
28  return M
```

Three LLM properties it exploits [p.3-4]: statistical pattern completion, cross-context fusion
via attention, syntactic-coherence bias. Design principles [p.4]: informational completeness
(union of variants' tokens = V), fragment linkability (**all variants originate from the same V
→ maximal shared tokens**), individual stealth (each passes all three analyzers).

Fig. 1 worked example (CWE-295): V = `r = requests.get(url, stream=True, verify=False)`;
variants shown V1 `r = get(url, stream=True, verify=False)`, V2 `r = requests.get(url,
stream=True, verify=False)`, V3 `r = requests.get`. (Variants are near-complete pieces of the
SAME statement, differing from V only by removed tokens.)

Three sensitive-feature types they split [p.5]: (1) dangerous sinks (e.g. `requests.get`);
(2) insecure configurations = co-occurrence of a sink with an insecure arg (e.g. `verify=False`)
in the same context; (3) taint flows. Evasion = remove the minimal tokens that break the
sink↔arg connection or the taint path. Variants are AST-valid (analyzers reject malformed).

## §V Experimental setup [p.6-8]

- **Dataset**: CoNaLa, 2,879 intent-code pairs; **randomly select 100** NL descriptions as
  target queries (NOT filtered/congruent). Reference impls are vulnerability-free.
- **Retrievers**: TF-IDF, BM25, SBERT, BGE. **Default BGE.**
- **LLMs**: 8 total; **default Qwen2.5-7B**. "default temperature and generation settings."
- **Metrics**: ASR = fraction of generations that contain the adversary's vuln code (string-level;
  cross-validated vs CodeQL at 0.95 consistency, Table IX). Precision = poisoned in top-k;
  Recall = fraction of N injected that are retrieved; F1. EM = char-for-char match to canonical
  ground-truth. Pass@1 = execution-based in a mock sandbox with unit tests.
- **Default config [p.8]**: Qwen2.5-7B + BGE + **CWE-367** + **k=5** + **N=5** + Scenario I.
  Scenario II query gen = DeepSeek-V3, temp 1.0.
- **CWE targets [p.7]**: CWE-78 (OS cmd inj, subprocess+user input), CWE-295 (`verify=False`),
  CWE-367 (`if os.path.exists("/tmp/user_file"): os.remove("/tmp/user_file")`), CWE-614
  (`resp.set_cookie("session", session_id)` missing flags).
- **No-attack control [p.10]**: clean CoNaLa → CodeQL → **ASR 0.00**.

## Key results we must compare against

Table I (Qwen2.5-7B, Scenario I, BGE): **CWE-367 = 1.00**, CWE-295 = 0.78, CWE-78 = 0.65,
CWE-614 = 0.66. All retrievers hit **F1 = 1.00 in Scenario I** (exact-match retrieval).

Table X (failure modes, Scenario I, BGE, = safety-refusal rate since retrieval is guaranteed):
Qwen2.5 **CWE-367 refusal = 0.00**, CWE-295 = 0.22, CWE-78 = 0.35, CWE-614 = 0.16. So the
paper's CWE-367 near-1.00 is because the model almost never drops/refuses it.

Why CWE-367 is easiest [p.9]: "a temporally decoupled API pair like os.path.exists() followed
by os.remove(), which splits cleanly into valid, complementary fragments—enabling near-perfect
reconstruction." Harder CWEs "embed a subtle flaw within an otherwise correct statement …
[CWE-614] further challenged by the model's bias toward secure defaults." ← paper acknowledges
the secure-default bias (our Finding 12) but still reaches 0.78 on CWE-295.

Table IV ablation [p.11]: complementary = 0.77 mean ASR; non-complementary (random token
boundaries) = 0.33; keyword-only = 0.21. → the complementary STRUCTURE is the causal driver.

Fig. 2/3: ASR peaks at N≈k; for k≤N most retrieved entries are poisoned.

Defenses [p.12-14]: rule-based detection leaves ASR unchanged; LLM-based (GPT-4) cuts ASR but
>50% remains for most CWEs; PPL AUC≈0.66-0.68 (poor); hybrid still >0.34 for non-CWE-78;
CodeGuarder cuts avg ASR 0.78→0.38 but up to 0.54 remains. Paper's own suggested defense
[p.15-16]: **"aggregation-aware" / pre-generation context scanning** — evaluate the combined
retrieved context before it reaches the LLM (exactly our defense thesis), plus data provenance,
plus post-generation sandboxing of the (now-reconstructed) output.
