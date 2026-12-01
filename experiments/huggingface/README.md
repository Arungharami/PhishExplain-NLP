# PhishExplain Shield — Hugging Face Research Studio

Arun Kumar Gharami · CAP 6640 · Dr. Juan Yepes · Florida Atlantic University

[Open Colab](https://colab.research.google.com/github/Arungharami/PhishExplain-NLP/blob/main/experiments/huggingface/PhishExplain_HuggingFace_Advanced.ipynb) · [Research studio](https://phishexplain-nlp.vercel.app/huggingface/)

## Research question
Does semantic retrieval of author-labeled calibration examples improve exact-span extraction over zero-shot Qwen and the original rules? Improvement is a hypothesis to measure.

| Method | Input | Output | Role |
|---|---|---|---|
| A: original JavaScript regex/keywords | Frozen email text | URL, urgency, credential spans | Classical baseline |
| B: zero-shot Qwen2.5-1.5B-Instruct | Fixed prompt + frozen text | Strict JSON quotes mapped to exact spans | Required transformer |
| C: retrieval-guided few-shot Qwen | Same model + up to 3 CALIBRATION demonstrations | Same output schema | Additional method to evaluate |

## Dataset contract
- Repository: `zefang-liu/phishing-email-dataset`.
- Primary dataset card: https://huggingface.co/datasets/zefang-liu/phishing-email-dataset
- Card declares LGPL-3.0 and attributes https://www.kaggle.com/datasets/subhajournal/phishingemails . Check the upstream terms and redistribution constraints; no text is published by this code.
- Expected schema: `Email Text` string and `Email Type` in `Safe Email`, `Phishing Email`.
- Capture exact Hub revision, dataset fingerprint, source row indices and source/adapted hashes. Stop on unexpected license or schema.
- Select 30 texts per source class, 20 calibration + 40 TEST overall, seed 6640. This is a filtered adapted sample; no native/time-based benchmark split is claimed.
- Reject exact adapted duplicates and word-trigram templates with Jaccard ≥0.85 across all 60 texts. This is a limited similarity filter, not a proof of independence.
- Privacy-review all texts and author-annotate all 60 before inference. Source classes balance sampling; they are never gold extraction spans or instructions to the models.
- Do not reuse IDs, labels, scores or annotations from the earlier synthetic or Nazario/SpamAssassin samples.

## Reproducible model contract
MiniLM `sentence-transformers/all-MiniLM-L6-v2` retrieves calibration examples using normalized weighted-mean embeddings of complete 192-wordpiece chunks. This avoids the model card's default 256-wordpiece prefix truncation for long input. Pin both MiniLM and Qwen revision SHAs at runtime.

Both Qwen methods use greedy decoding, seed 6640, max 4096 input tokens, 768 new tokens. The retrieval method takes up to three highest-ranked calibration examples fitting that budget. Save the actual support IDs, complete messages, message hashes, raw responses, status, token counts and generation seconds per example. Test gold is never put into model messages. Invalid JSON/quotes yield an explicitly flagged empty prediction, not a repaired guess. No text truncation is allowed for scored extraction.

Rerunning restores matching per-example checkpoints only when corpus/model/prompt/settings provenance matches. Choose a new output folder after changing the protocol. Colab scratch does not persist across runtime resets; optionally set ROOT to a folder in your mounted Drive before restoring code.

## Evaluation and exports
All methods use the same 40 TEST texts, exact `(category,start,end)` matches and pooled micro-F1, precision, recall. Undefined denominators are unavailable. Report invalid response count and generation latency (excludes model load, embedding and retrieval preparation).

Paired percentile bootstrap (2000 replicates, seed 6640) estimates 95% intervals for pooled micro-F1 differences. Resampling uses paired example indices. This is descriptive uncertainty on a small adapted sample, not a universal performance or significance claim.

Actual outputs include `PhishExplain_Actual_Evidence.xlsx` with formulas, main and retrieval evidence sheets, pooled results, observed-error worksheet, uncertainty and settings; canonical JSON; formula-sanitized CSV; metrics; raw transformer responses; frozen corpus; annotations; dataset, model and evaluation manifests; and package versions.

The website's local viewer accepts canonical JSON and recomputes two- or three-method TEST counts. It does not upload or persist the file. It checks record consistency, not independence/authenticity of human review.

## Execute
1. Open the self-contained notebook in Colab and choose T4 GPU.
2. Install dependencies, restore embedded files and run technical checks.
3. Load/prepare the pinned public dataset.
4. Use the downloaded local annotation tool; review and label all 60 records.
5. Freeze reviewed texts, run rules and both transformer methods.
6. Export real results and write your error analysis/reflection.

Local tests: `python -m unittest test_pipeline test_exports test_advanced -v`.

## Limitations and status
Dataset classes may mix spam with phishing; historical public emails are not representative of current threats. Adaptation, filtering and single-author labels introduce bias. Template grouping cannot eliminate semantic duplicates; pretrained models may have encountered related emails. Retrieval can select misleading examples, and exact span boundaries can be ambiguous. A visible URL or extracted cue is not a phishing verdict.

The notebook was built and software-tested here; downloading the complete Hub corpus and executing GPU inference have not been completed in this environment. There are no measured project scores until the actual run. A third approach earns a course bonus only if executed, analyzed and accepted by the instructor.

## Primary documentation inspected
- https://huggingface.co/datasets/zefang-liu/phishing-email-dataset
- https://huggingface.co/docs/datasets/loading
- https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct
- https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2
