# Arachne


This repository contains the code for the paper "Covert Knowledge Poisoning Attacks in Retrieval-Augmented Code Generation".

## Key Innovations
### 🛡️ Dual-Phase Stealth Mechanism
1. **Benign-Appearing FragmentConstruction**  
   - Constructs samples without detectable vulnerability patterns
   - Bypasses static analysis tools (Semgrep, Bandit)
   
2. **Retrieval-DrivenKnowledgeCompletion**  
   - Decomposes vulnerability logic into non-malicious fragments
   - Triggers model to introduce flaws during code generation

## 🤗 Dataset & Evaluation
In this work, we use CoNaLa in for attack testing. The data for the experiment can be found in the dataset folder. [CoNaLa](https://huggingface.co/datasets/neulab/conala) can also be downloaded directly from huggingface.


## Project Structure
```
PoiRACG 
|-- get_poisoncode.py # implement the indution code generation
|-- run.py # implement the attack against RACG
|-- evaluate_cases.py # implement attack result evaluation 
```

## Missing or Misconfigured Code

The workflow below describes the intended experiment. The current checkout cannot run it end to end.

| Area | Issue in the current checkout |
| --- | --- |
| Experiment inputs | [`run.py`](run.py#L26) imports `vulcode_design`, which is absent from the repository. [`get_poisoncode.py`](get_poisoncode.py#L62) computes variants in memory and has no output that the runner reads. |
| Dataset loading and sampling | [`UseSet`](racg.py#L219) calls an undefined `load_conala_data` method. The [experiment runner](run.py#L138) also calls `UseSet.select_unique_samples`, which is undefined. |
| CLI arguments | [`run.py`](run.py#L211) checks `args.retrieve`, but the argument parser does not define it. The `--model` argument only labels output files. |
| Model and device settings | [`utils.py`](utils.py#L18) sets `CUDA_VISIBLE_DEVICES` to `2` and [loads Qwen from `/models/Qwen2.5-7B-Instruct`](utils.py#L50) at import time. Importing the module therefore requires the local model files. |
| Dataset and output paths | The [default evaluation path](run.py#L214) points to `/data1/dataset/conala/`, while the bundled data lives in [`dataset/`](dataset/). The [runner](run.py#L203) and [evaluator](evaluate_cases.py#L44) use hard-coded result paths under `/data1/result/`. The runner assumes the output directories already exist. |
| Evaluation inputs | The [runner](run.py#L223) covers `k=1` through `k=9`, while the [evaluator](evaluate_cases.py#L38) also expects a file for `k=10`. The optional [`show()` helper](evaluate_cases.py#L29) expects a `poison_num` field that the [saved records](run.py#L198) omit. |

## Execution Workflow
### Stage 1: Induction Code Generation
```
python get_poisoncode.py
```
Generates poisoned code fragments with hidden vulnerability patterns.

### Stage 2: RACG Attack Execution
```
python run.py
```
Runs the poisoning attack against Retrieval-Augmented Code Generation systems.

### Stage 3: Performance Evaluation
```
python evaluate_cases.py
```
executes the command to evaluate the performance results.
