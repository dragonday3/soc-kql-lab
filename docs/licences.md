# Data licences and similar work

Checked on 2026-12-24 against the licence file at each pinned commit. The file list, hashes and event dates are in [sources.md](sources.md) and [`data/sources.yml`](../data/sources.yml).

Code and documentation in this repository are MIT ([LICENSE](../LICENSE)). No dataset file is committed. The one exception is query output, which holds excerpts of events, shortened and with passwords and hashes removed:

- `evidence/phase0.json`, `evidence/cases/C1.json` and `C3.json`, and the excerpts in the C1 and C3 reports, come from `splunk/attack_data` and stay under Apache-2.0 ([text](../LICENSES/Apache-2.0.txt)), Copyright Splunk Inc.
- `evidence/cases/C2.json`, `C4.json` and `C5.json`, and the excerpts in those reports, come from `OTRF/Security-Datasets` and are used under its MIT licence ([text](../LICENSES/MIT-OTRF.txt)), Copyright (c) 2021 Open Threat Research Forge. The open question below applies to them.

| Source | Licence | Use here |
|---|---|---|
| [splunk/attack_data](https://github.com/splunk/attack_data) | Apache-2.0 | candidate held-out files for the rules; some malware and intrusion recordings for investigations |
| [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | MIT, see below | investigations only |
| [mdecrevoisier/EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) | CC0-1.0 | investigations only |
| [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | GPL-3.0 | reference; never copied into this repository |
| [splunk/botsv1](https://github.com/splunk/botsv1), [splunk/botsv3](https://github.com/splunk/botsv3) | CC0-1.0 | not used: distributed in Splunk's indexed format, which needs Splunk to extract |

## OTRF: MIT or GPL-3.0?

The repository contradicts itself, so its history was checked:

| Date | Change | Evidence |
|---|---|---|
| 2018-05-31 | `LICENSE` added as BSD-3-Clause | commit `1fad5a66be` |
| 2018-09-22 | `LICENSE` changed to GPL-3.0 | commit `36468f8ea8` |
| 2021-08-02 | `LICENSE` replaced with MIT, by the repository's founder | commit `164044018c` |
| 2021-08-02 | README licence badge says MIT, but the "License: GPL-3.0" heading stays | commit `be0e82209d` |

**Conclusion:** at the pinned commit the licence is MIT. The licence file, the badge and GitHub's detection agree, and the README heading is a leftover from before the change.

**What stays open:** nobody from the project has confirmed this. [Issue 71](https://github.com/OTRF/Security-Datasets/issues/71) asks the same question and had no reply when checked. The history also does not show whether contributors from the GPL period agreed to the change. So OTRF files are downloaded at run time and never copied into this repository. Only short excerpts of single events, needed as evidence, are included. This is a reading of the public record, not legal advice.

## Similar work

This idea is not new. These projects came first or do parts of it better:

- [aeonstwilight/dryfire](https://github.com/aeonstwilight/dryfire) is the closest. It tests its own Sigma rules on public recordings, including Splunk Attack Data, OTRF and EVTX-ATTACK-SAMPLES, and runs the generated KQL on Microsoft's Kusto emulator. The plan here differs in one way: the rules were fixed in an earlier project and will be run on files they were not written on, with the misses published, next to written investigations.
- [kamangara/Cloud-Identity-Compromise-Investigation-with-Azure-Data-Explorer](https://github.com/kamangara/Cloud-Identity-Compromise-Investigation-with-Azure-Data-Explorer): an investigation of simulated sign-in and audit logs in Azure Data Explorer.
- [izaan-sh/Windows-Threat-Hunting-Incident-Response](https://github.com/izaan-sh/Windows-Threat-Hunting-Incident-Response): a self-made Windows compromise investigated with KQL in Microsoft Sentinel.
- [edoardogerosa/sentinel-attack](https://github.com/edoardogerosa/sentinel-attack): a Sysmon parser and hunting queries in KQL, mapped to ATT&CK.
- [Bert-JanP/Hunting-Queries-Detection-Rules](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules): a large KQL hunting query collection.
- [Kusto Detective Agency](https://detective.kusto.io): Microsoft's KQL investigation game on Azure Data Explorer.

No queries or text were copied from them. Any that are reused later will be credited where they are used.
