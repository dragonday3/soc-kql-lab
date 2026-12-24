# soc-kql-lab

Public attack datasets loaded into a real Kusto (KQL) engine and investigated as known-answer exercises.

Status: Phases 0 to 4. Five of the eight cases are done. No detection-rule results exist yet.

- **Phase 0, feasibility:** one small dataset was ingested and one query was run. See [docs/phase0-feasibility.md](docs/phase0-feasibility.md).
- **Phase 1, sources:** candidate files are pinned by commit, size and sha256, and their event dates were checked. See [docs/sources.md](docs/sources.md), and [docs/licences.md](docs/licences.md) for licences and similar work.
- **Phase 2, the plan:** [PREREG.md](PREREG.md) fixes 8 cases, what counts as found in each, and how 50 detection rules will be tested, before any of it is run. It is in force from the git tag `cases-v1`. [docs/rule-coverage.md](docs/rule-coverage.md) shows what the held-out data can and cannot test.
- **Phase 3, ingestion:** the case files and the held-out files are loaded by script, and the row count of every file is compared with the catalogue. The reader and all 50 queries were first tested on made-up events. See [docs/ingestion.md](docs/ingestion.md).
- **Phase 4, investigations:** cases C1 to C5 are done as known-answer exercises, with queries, a timeline and an incident report for each. The scores, misses included, are in [reports/README.md](reports/README.md). Cases H1 to H3 are reserved for hands-on work and have not been queried.
- **Next:** the 50 rules on the held-out data. None has been run on it yet.

The engine is an Azure Data Explorer free cluster. It uses the same query language as Microsoft Sentinel, but it is not Sentinel.

## Reproduce Phase 0

You need Python 3.10 and your own free cluster (https://dataexplorer.azure.com/freecluster).

```
py -3.10 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

Download [the T1197 Sysmon log at the pinned commit](https://media.githubusercontent.com/media/splunk/attack_data/5950536c6392deaf5332da997ce41c48f4ac4e05/datasets/attack_techniques/T1197/atomic_red_team/windows-sysmon.log), put `KUSTO_CLUSTER` and `KUSTO_DB` in a git-ignored `.env`, then run `.venv\Scripts\python scripts\phase0.py <file>`. You sign in with a device code; the token is kept in memory only. Add `--replace` to drop the table and repeat the run. This was tested with a work or school account. A personal Microsoft account needs `KUSTO_TENANT` set to a different tenant, which is not tested here.

## If the cluster is lost

The cluster depends on one Microsoft account and a free service, so it can disappear. Nothing is stored only there: create a new free cluster, change `.env`, and load the data again as below.

## Load the data

```
.venv\Scripts\python scripts\ingest.py test
.venv\Scripts\python scripts\ingest.py load
.venv\Scripts\python scripts\ingest.py report
```

`test` sends made-up events through the reader and the 50 queries. `load` drops and rebuilds the tables `CaseEvents` and `HeldOut`, so it can be repeated; it reads the files from the pinned commits into memory, checks their hashes and keeps no dataset file on disk. It refuses to run if the test has not passed on the same code. Each of the two asks for a device-code sign-in. `ingest.py dry` reads everything without a cluster.

## Run the investigations

```
.venv\Scripts\python scripts\cases.py run
.venv\Scripts\python scripts\cases.py report
.venv\Scripts\python scripts\cases.py check
```

`run` needs a sign-in, sends the queries in `queries/cases/` and saves their output, with passwords, hashes and long encoded text removed. `report` builds the pages in `reports/` from that output and from the texts in `data/findings/`. `check` works offline: every cited event must be in the saved output, and every score must match what its query returned. It cannot judge whether an event really proves an item; that needs a reader.

## Check the sources

```
.venv\Scripts\python scripts\sources.py verify
```

This downloads every catalogued file again, about 1.4 GB, and compares it with `data/sources.yml`. Nothing is written to disk.

## Check the plan

Offline, no cluster needed. The first command checks that the cases, rules and held-out files agree with the catalogue. The others check the 50 rule queries and the case queries with Microsoft's KQL parser (Node.js needed).

```
.venv\Scripts\python scripts\prereg.py check
npm install --no-save --ignore-scripts @kusto/language-service-next@12.4.1
node scripts/kql-check.js
```

`queries/rules/` is regenerated with `scripts/prereg.py rules`, in a separate environment with `requirements-rules.txt`.

## Data and licence

Code and documentation are MIT ([LICENSE](LICENSE)). Dataset files are not copied into this repository. The rules behind `queries/rules/` come from [purple-detection-lab](https://github.com/dragonday3/purple-detection-lab), also MIT. The event excerpts in `evidence/` and `reports/` stay under the licences of their sources: Apache-2.0 for `splunk/attack_data` (Phase 0, C1, C3) and MIT for `OTRF/Security-Datasets` (C2, C4, C5). Details are in [docs/licences.md](docs/licences.md).

## AI assistance

An AI assistant (Claude) wrote the scripts and documentation in this repository, chose the datasets, ran the ingestion and the Phase 0 query, drafted the cases and the test plan, wrote the made-up test events, wrote and ran the queries of cases C1 to C5 and wrote their reports, and researched the licences and similar work. Cluster creation and sign-in were done by hand.
