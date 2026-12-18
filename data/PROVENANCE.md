# Provenance — unified corpus

Rendered by `scripts/render_data_docs.py` from `data/processed/manifest.json`
(created 2026-12-18T23:04:30.731032+00:00). Everything below is reproducible from the two files.

- rows kept: 1,609,978
- benign / phishing: 405,159 / 1,204,819
- registrable domains: 732,188
- kept per source: {"PhreshPhish train": 52255, "PhreshPhish test": 18553, "MURL": 783702, "PhishBD_2026": 131167, "LegitPhish": 100873, "Tranco JZPGY top10k": 10000, "Tranco partition A (train)": 7094, "Tranco partition B (sealed eval)": 2906, "Common Crawl CDX": 0, "OpenPhish": 300, "Phishing.Database": 789054, "conflicting_urls_removed": 696}
- drops: {"PhreshPhish train:unparseable": 56, "PhreshPhish test:unparseable": 113, "MURL:unparseable": 2854, "PhishBD_2026:unparseable": 82, "Phishing.Database:unparseable": 5147, "training_rows_removed_for_eval_domain_overlap": 209863}
- conflicting_url removals: 696
- eval_overlap removals from train: 209,863
- split counts: {"eval_fresh": 766347, "train_dev": 433463, "eval_sealed": 116964, "holdout": 109545, "validation": 97014, "calibration": 83854, "eval_tranco": 2791}
- PhreshPhish benchmark hash matching: {}
- tranco: id=JZPGY created=2026-11-04
- no_url_requests: True
- phresh_columns_read: ['url', 'label', 'target', 'date', 'lang']
- phresh_html_loaded: False
