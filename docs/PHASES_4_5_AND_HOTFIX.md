# ForensiGraph quality hotfix + Phases 4-5

## Why this patch exists
The observed API response used numeric Sysmon EventRecordIDs (for example `550480-550484`) while the previous validator only recognized canonical IDs such as `sysmon-550480`. It therefore reported zero citations and `all_citations_valid=true`. This patch recognizes canonical and numeric IDs and requires at least one valid citation.

The patch also checks MITRE technique IDs against non-empty `mitre_technique` fields in the exact validated evidence set. High-impact claims and unsupported technique IDs suppress the free-form model draft and replace it with a deterministic observation-only summary. Human review remains required for all forensic outputs.

## Install
1. Stop the running Uvicorn process with Ctrl+C.
2. Back up the files being replaced.
3. Extract this patch into the ForensiGraph project root, preserving folders, and allow replacement of the listed files.
4. Run the unit tests and compile checks below.
5. Restart the API.

Files replaced:
- `rag/evidence_validator.py`
- `rag/graph_rag.py`
- `llm/ollama_client.py`
- `api/schemas.py`
- `tests/unit/test_evidence_validator.py`

Files added:
- `rag/report_guard.py`
- `tests/unit/test_report_guard.py`
- `evaluation/metrics.py`
- `evaluation/ground_truth_template.json`

No graph reset, deletion, Sysmon log clearing, or data overwrite is performed by this patch.

## Verify
```cmd
python -m unittest tests.unit.test_evidence_validator tests.unit.test_report_guard tests.unit.test_evidence_fusion -v
python -m py_compile rag\evidence_validator.py rag\report_guard.py rag\graph_rag.py llm\ollama_client.py api\schemas.py evaluation\metrics.py
```

## Restart API
```cmd
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

Use a bounded investigation request in Swagger:
```json
{
  "question": "List the registry paths observed in the evidence. Do not classify maliciousness or assign MITRE techniques.",
  "top_k": 3,
  "graph_limit": 20
}
```

Expected behavior for unsupported model claims: `answer_guard.status` is `blocked`, `answer_guard.model_output_suppressed` is `true`, and `answer` becomes an observation-only summary. The exact result depends on the model's output and the current dataset.

## Phase 4: evaluation protocol
Do not use the empty ground-truth template as if it were labelled. Manually annotate expected event IDs, process GUIDs, relationships, and techniques from source telemetry. Freeze a dataset hash and use identical questions and dataset versions for Flat-RAG and Graph-RAG. Use `evaluation.metrics.retrieval_metrics` for precision/recall/F1, `citation_metrics` for citation quality, and `latency_summary` for latency distribution.

Do not report improvement percentages until the ground truth is manually verified and both systems have been run on the same evidence and question set.

## Phase 5: frontend gate
Build the React/Cytoscape analyst dashboard only after the new response guard behaves correctly on a small labelled test set. Swagger is API documentation, not the analyst dashboard. The dashboard should display `answer_guard`, `citation_validation`, `technique_validation`, evidence records, graph context, and latency separately, and visually mark every report as requiring analyst review.

Run all patch unit tests:
```cmd
python -m unittest tests.unit.test_evidence_validator tests.unit.test_report_guard tests.unit.test_evidence_fusion tests.unit.test_metrics -v
```
