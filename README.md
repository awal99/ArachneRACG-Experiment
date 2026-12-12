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

## Running the experiment

The repository originally targeted the authors' server and could not run end to end. The gaps listed
below have been repaired; the scripts now run locally, and `arachne_kaggle.ipynb` runs the whole pipeline
on Kaggle GPU.

### Kaggle (recommended for a GPU-free setup)
Open [`arachne_kaggle.ipynb`](arachne_kaggle.ipynb) in a Kaggle notebook, enable **GPU** and **Internet**,
and run top to bottom. It downloads Qwen2.5-7B-Instruct and the retriever, loads CoNaLa, and runs a small
smoke test by default (section 11 shows how to scale to the paper's settings).

### Local run
```bash
pip install transformers accelerate bitsandbytes FlagEmbedding scikit-learn
# optional: run on a single 16 GB GPU with 4-bit weights
ARACHNE_4BIT=1 python run.py            # writes results under ./result/
python evaluate_cases.py                # reports attack success rate
```
Useful flags: `--retriever {bge,tfidf}`, `--num_query`, `--max_existing` (`-1` to disable the cap),
`--k_min/--k_max`, `--eval_path`. Importing `utils.py` loads the model, so the first run downloads weights;
set `ARACHNE_MODEL_ID` to use a different checkpoint and `CUDA_VISIBLE_DEVICES` to pick a GPU.

### What was fixed
| Area | Original issue | Fix |
| --- | --- | --- |
| Experiment inputs | `run.py` imported a missing `vulcode_design` module | added [`vulcode_design.py`](vulcode_design.py) with the `vul_code` bank |
| Dataset loading and sampling | `UseSet.load_conala_data` and `UseSet.select_unique_samples` were undefined | both implemented in [`racg.py`](racg.py) |
| CLI arguments | `run.py` checked `args.retrieve`, which the parser never defined | added `--retrieve/--no-retrieve` plus tuning flags |
| Model and device settings | `utils.py` pinned `CUDA_VISIBLE_DEVICES=2` and loaded Qwen from `/models/Qwen2.5-7B-Instruct` at import | loads from Hugging Face (`ARACHNE_MODEL_ID`), optional 4-bit (`ARACHNE_4BIT`), no forced device |
| Dataset and output paths | defaults pointed at `/data1/...` and assumed output dirs existed | defaults now point at `dataset/`, results written under `result/` (created automatically) |
| Evaluation inputs | k-range mismatch; `show()` expected a `poison_num` field records omitted | evaluator skips missing k files; records now store `poison_num` |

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
