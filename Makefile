.PHONY: all data train eval gates test lint api ui readme clean

all: data train eval gates readme

data:
	uv run python scripts/ingest_external.py
	uv run python scripts/artifact_audit.py
	uv run python scripts/render_data_docs.py

train:
	uv run python scripts/train_v2.py

eval:
	uv run python scripts/evaluate_v2.py
	uv run python scripts/serve_eval_parity.py

gates: test
	uv run python scripts/gates.py

test:
	uv run pytest -v

lint:
	uv run ruff check src tests app

readme:
	uv run python scripts/render_readme.py

api:
	uv run uvicorn phishing_url_detection.api:app --host 127.0.0.1 --port 8000

ui:
	uv run streamlit run app/streamlit_app.py

clean:
	rm -rf .venv .pytest_cache .ruff_cache
