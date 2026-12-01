# PhishExplain-NLP: Kaggle experiment workflow

Owner: Arun Kumar Gharami. CAP 6640, Dr. Juan Yepes. Due December 4, 2026.

## Start here
1. Open `PhishExplain_Kaggle_Complete.ipynb` in Google Colab. Select a T4 GPU. Enter the exact Kaggle license when prompted; the notebook preserves your entry on rerun.
2. Run the setup cells. The notebook embeds and restores the code and annotation tool; no code-file uploads or repository clone are required.
3. Run the dataset cell. It downloads `naserabdullahalam/phishing-email-dataset` using KaggleHub. If authentication/download fails, download `Nazario.csv` and `SpamAssasin.csv` from the Kaggle page and upload them or the Kaggle ZIP in the next cell. Do not substitute the preprocessed combined file: this experiment needs intact URL and phrase boundaries.
4. Check the dataset's license/terms on Kaggle and record them in the notebook. Direct Kaggle access was network-restricted during preparation, so its license has not been independently verified here.
5. The notebook samples 60 public-source messages: 30 from Nazario and 30 SpamAssassin rows with source label 0. It removes the known mailbox-instruction message, missing/overlong bodies, exact duplicates and obvious identifiers. It preserves source row IDs and hashes. These are **adapted public texts**, not unchanged raw emails.
6. Download the annotation JSON and HTML tool from Colab. Open `annotation.html` locally in your browser and load that JSON. Check and edit all 60 texts for residual personal information. Check the privacy box for each row. Any edit clears that row's existing labels.
7. In the same annotation tool, label each held-out TEST email yourself **before opening model outputs**. Select exact text, choose URL/URGENCY/CREDENTIAL, then Add span. For no spans choose an empty list by marking the row reviewed. Record your name. Export reviewed annotations. The notebook freezes the reviewed texts before inference and rejects changed text or missing labels.
8. Upload the reviewed JSON and run the baseline, transformer, validation and scoring cells. Scores remain unavailable unless all 40 held-out examples have human labels and both model runs exist.
9. Download the ZIP of actual outputs. Keep `evidence.csv`, `metrics.json`, raw transformer responses, the frozen corpus and the run manifest. The CSV is the example-level evidence spreadsheet and opens in Excel. The notebook also exports PhishExplain_Actual_Evidence.xlsx with metric formulas, actual predictions, observed errors and run settings.
10. Use actual held-out scores and three observed errors per method in the memo and slides. Write your own half-page reflection, including AI assistance. Read the cited sources yourself. Do not call the project completed while these steps remain open.

## Annotation definitions
- URL: visible HTTP(S) URL, including neutral links. Exclude trailing sentence punctuation.
- URGENCY: recipient-directed pressure, threatened consequence or action deadline. Exclude ordinary schedules, negated demands and educational quotations. Select the smallest contiguous phrase that carries the cue; separate disjoint cues.
- CREDENTIAL: a current request to enter/provide/share a sign-in secret. Exclude safety warnings, reported quotations, and a password-reset instruction that does not itself request disclosure/entry of a secret.
- Use zero-based Unicode code-point offsets, end exclusive. The tool computes them. The JavaScript baseline's UTF-16 indices are explicitly converted before scoring.

## What has and has not run
Preparation includes executable code and local tests of parsing, privacy replacements, span alignment and scoring. No Kaggle dataset download or transformer inference has succeeded in this workspace. No performance numbers, gold labels or personal reflection have been invented. The model is Qwen/Qwen2.5-1.5B-Instruct when the notebook executes; it is not the ChatGPT assistant used to prepare this package.

## Links
- Dataset: https://www.kaggle.com/datasets/naserabdullahalam/phishing-email-dataset
- Repo: https://github.com/Arungharami/PhishExplain-NLP
- Demo: https://phishexplain-nlp.vercel.app
- Model: https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct

This package changes the experiment corpus from the earlier 60 synthetic candidates to a new Kaggle-derived sample. Never combine results or labels across those two corpora.
