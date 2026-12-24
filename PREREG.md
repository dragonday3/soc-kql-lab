# Pre-registration (draft, not tagged)

Not in force yet. The cases, rules and metrics are written in Phase 2 and tagged `cases-v1` before any investigation query or rule is run. For now this file only records what was already known about the data.

## What was seen before

**splunk/attack_data, the main held-out source for the rules**

- The detection lab ([purple-detection-lab](https://github.com/dragonday3/purple-detection-lab)), where the rules were written, lists its role as "reserve", with the note "Used only to fill technique or benign-data gaps" (`DATA_LICENSES.md`).
- While that lab was being built, the repository was searched for benign Windows recordings at commit `8c0e2c6d6354626494c25c8c76c7dd9ad6d552cb`. None were found (`docs/tooling.md`). So its folder and file names were visible to the author before this project.
- The lab took no files from it: none are in its `data/manifest.yml`, and `data/sources.yml` here compares the hashes of the two projects. That finds byte-identical files only, not the same recording in another format.
- The recordings are public and widely used to test detections, so the public rules and write-ups that informed the lab may have been shaped by them.
- In Phase 0 of this project, one file was read and queried: `T1197/atomic_red_team/windows-sysmon.log`. **T1197 is excluded from every case and every held-out result.** Files labelled T1197 or BITS in the other sources are marked `excluded` in `data/sources.yml` too.
- In Phase 1, folder names, file names and sizes were read to choose candidates, and the candidate files were downloaded to record their size, hash, log type and event dates. No event content was printed or queried by the catalogue script. When the timestamp formats were checked, the first 350 bytes of four files were displayed: `T1021.002/atomic_red_team/windows-security.log`, `T1003.001/atomic_red_team/windows-powershell.log`, `T1003.001/snapattack/snapattack.log` and `malware/conti/inf1/windows-sysmon.log`. That showed the header of the first event in each and, for the first two, the first words of its message.
- Also in Phase 1, a check of event counts printed short fragments of script text (up to 12 characters per line) from `T1059.001/powershell_script_block_logging/sbl_xml.log`, including names of attack tools. That was a mistake. **The file is excluded from every case and every held-out result.**

**The other sources**

- OTRF/Security-Datasets and EVTX-ATTACK-SAMPLES were development data for the rules. The OTRF files catalogued here are its multi-stage recordings, which are not in the lab's `data/manifest.yml`, but they come from the same authors.
- EVTX-to-MITRE-Attack was the detection lab's held-out set and has been scored.
- None of the three can test those rules again. They may only be used for investigations, with this history stated.

All of these datasets are public and labelled, and the AI assistant has probably seen write-ups of them. The investigations are known-answer exercises.
