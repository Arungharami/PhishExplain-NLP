# Literature notes for the research memo

These sources were opened during package preparation on December 1, 2026. The student must read every source they cite. These notes do not imply that the student has read them, completed an experiment or reproduced published results.

## Research papers

[1] I. Fette, N. Sadeh, and A. Tomasic, “Learning to detect phishing emails,” in Proceedings of the 16th International Conference on World Wide Web, 2007. https://archives.iw3c2.org/www2007/paper550.php.html

The authors use features designed to capture deception in email. This motivates a transparent baseline for observable cues. Their target is message-level phishing detection. This project's span-level extraction target requires different gold labels and scoring. Published classification performance is not a baseline score for this project.

[2] A. Al-Subaiey, M. Al-Thani, N. A. Alam, K. F. Antora, A. Khandakar, and S. A. U. Zaman, “Novel interpretable and robust web-based AI platform for phishing email detection,” arXiv:2405.11619, 2024, revised 2026. https://arxiv.org/abs/2405.11619

This study links to the selected Kaggle collection and discusses an interpretable web application for phishing classification. It provides relevant domain context and a primary-source connection to the dataset. Its classification result must not be reused as this project's measurement. Differences in source corpora and preprocessing should be discussed when interpreting generalization.

[3] J. Devlin, M.-W. Chang, K. Lee, and K. Toutanova, “BERT: Pre-training of deep bidirectional transformers for language understanding,” in Proceedings of NAACL-HLT, 2019, pp. 4171–4186, doi: 10.18653/v1/N19-1423. https://aclanthology.org/N19-1423/

BERT illustrates learning representations from both left and right context and adapting them to downstream tasks. It supports the conceptual motivation for contextual language modeling. The proposed method here uses a prompted causal Qwen model rather than a fine-tuned BERT head. Those architectures and training procedures should not be presented as identical.

[4] A. Vaswani et al., “Attention is all you need,” in Advances in Neural Information Processing Systems, vol. 30, 2017. https://papers.neurips.cc/paper/7181-attention-is-all-you-need

The paper introduces an attention-based Transformer architecture. It provides background for comparing learned contextual computation with fixed lexical matching. It does not evaluate phishing extraction, so it cannot establish an expected F1 for this study.

## Domain application and implementation sources

[5] Apache Software Foundation, “Apache SpamAssassin.” Accessed Dec. 1, 2026. https://spamassassin.apache.org/

SpamAssassin is an email-filtering application combining multiple analysis tests, including text analysis and Bayesian filtering. It is an appropriate outside-class domain technology if it was not covered in class. Compare its email-filtering workflow with this project's smaller evidence-extraction experiment. Do not claim to have run a SpamAssassin benchmark; the SpamAssassin corpus used as data and the SpamAssassin application are distinct.

[6] OWASP Gen AI Security Project, “LLM01:2025 Prompt injection.” Accessed Dec. 1, 2026. https://genai.owasp.org/llmrisk/llm01-prompt-injection/

This guidance motivates treating email content as untrusted data, validating structured output and limiting model privileges. These controls reduce particular risks but do not prove immunity to prompt injection. The current experiment does not execute links or send messages.

[7] Qwen, “Qwen2.5-1.5B-Instruct,” Hugging Face model card. Accessed Dec. 1, 2026. https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct

The model card identifies a public instruction-tuned causal Transformer and documents its use through Transformers. The notebook resolves and records a model commit at execution time. The card's general capabilities are not experimental results for the selected emails.

## Dataset citation and remaining check

[8] N. A. Alam, “Phishing email dataset,” Kaggle. https://www.kaggle.com/datasets/naserabdullahalam/phishing-email-dataset

The primary paper [2] supplies the dataset link. Direct Kaggle access was network-restricted during preparation. Record the dataset version, downloaded file hashes and actual license/terms when the files are available. Do not infer a license from a third-party repository or treat a class label as a gold span annotation.
