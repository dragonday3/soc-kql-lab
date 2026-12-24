# soc-kql-lab

Public attack datasets loaded into a real Kusto (KQL) engine and investigated as known-answer exercises.

Status: Phase 0 (feasibility) only. One small dataset was ingested and one query was run: see [docs/phase0-feasibility.md](docs/phase0-feasibility.md). No investigations and no detection-rule results exist yet.

The engine is an Azure Data Explorer free cluster. It uses the same query language as Microsoft Sentinel, but it is not Sentinel.

## Reproduce Phase 0

You need Python 3.10 and your own free cluster (https://dataexplorer.azure.com/freecluster).

```
py -3.10 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

Download [the T1197 Sysmon log at the pinned commit](https://media.githubusercontent.com/media/splunk/attack_data/5950536c6392deaf5332da997ce41c48f4ac4e05/datasets/attack_techniques/T1197/atomic_red_team/windows-sysmon.log), put `KUSTO_CLUSTER` and `KUSTO_DB` in a git-ignored `.env`, then run `.venv\Scripts\python scripts\phase0.py <file>`. You sign in with a device code; the token is kept in memory only. This was tested with a work or school account. A personal Microsoft account needs `KUSTO_TENANT` set to a different tenant, which is not tested here.

## Data

`splunk/attack_data` (Apache-2.0), Splunk Inc. The dataset file is not copied into this repository; `evidence/phase0.json` contains rows returned by the query.

## AI assistance

An AI assistant (Claude) wrote the script and documentation in this repository, chose the Phase 0 dataset, and ran the ingestion and query. Cluster creation and sign-in were done by hand.
