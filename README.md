# Modifications to the DeTT&CT Working Tree

This document lists every change made to the DeTT&CT working tree
(based on upstream `rabobank-cdc/DeTTECT`, v2.2.0) for the SOCaaS
detection coverage analysis presented in this thesis.

Changes fall into two groups:

- **Part A — Patches to existing upstream files.** Edits to source files
  that ship with DeTT&CT. Two Python source files were patched.
- **Part B — Files and directories added.** New artifacts placed inside
  the DeTT&CT working tree to support the analysis. One Python script
  and one directory were added. One file inside the added directory was
  also edited; that edit is documented in Part B with the directory it
  belongs to.

---

# Part A — Patches to existing upstream files

## A.1. `attack_taxii_client.py` — deprecation filter disabled

**File.** `attack_taxii_client.py` (upstream DeTT&CT source).

**Function modified.** `remove_revoked_deprecated`, lines 81–91 of the
original.

**Change.** The function was rewritten as a no-op. The original
implementation removed any STIX object carrying `x_mitre_deprecated=True`
or `revoked=True` from the loaded ATT&CK dataset.

Original:

```python
def remove_revoked_deprecated(self, stix_objects):
    """Remove any revoked or deprecated objects from queries made to the data source"""
    return list(
        filter(
            lambda x: x.get("x_mitre_deprecated", False) is False
                  and x.get("revoked", False) is False,
            stix_objects
        )
    )
```

Patched:

```python
def remove_revoked_deprecated(self, stix_objects):
    """No-op: deprecated/revoked filtering disabled for thesis analysis."""
    return list(stix_objects)
```

**Reason.** Within ATT&CK v16, several techniques referenced by ArcSight
Default Content are flagged with `x_mitre_deprecated=True`. The default
filter would drop them at load time, causing DeTT&CT to print
`Technique X does not exist (anymore) in ATT&CK` and to omit them from
the generated layer. The patch preserves the v16 identifier set in full.

**Side effect.** The `--health` check no longer warns about deprecated
techniques in the input YAML. This is a deliberate trade-off and does
not affect score computation.

---

## A.2. `generic.py` — skip unresolvable `detects` relationships

**File.** `generic.py` (upstream DeTT&CT source).

**Function modified.** `_convert_stix_techniques_to_dict`, around line 64
of v2.2.0.

**Change.** The loop that builds the technique -> data-component lookup
was made tolerant of relationships whose source is not a known data
component. A single guard line was added before the dictionary access.

Original:

```python
relationships = mitre.get_relationships(relationship_type='detects')
tech_dc_lookup = {}
for rl in relationships:
    if rl['target_ref'] not in tech_dc_lookup.keys():
        tech_dc_lookup[rl['target_ref']] = []
    tech_dc_lookup[rl['target_ref']].append(
        dc_lookup[rl['source_ref']]['name']
    )
```

Patched:

```python
relationships = mitre.get_relationships(relationship_type='detects')
tech_dc_lookup = {}
for rl in relationships:
    if rl['source_ref'] not in dc_lookup:        # skip detection strategies, analytics, etc.
        continue
    if rl['target_ref'] not in tech_dc_lookup.keys():
        tech_dc_lookup[rl['target_ref']] = []
    tech_dc_lookup[rl['target_ref']].append(
        dc_lookup[rl['source_ref']]['name']
    )
```

**Reason.** In October 2025 MITRE introduced the Detection Strategy
framework with ATT&CK Specification 3.3.0. The release added a new STIX
object type `x-mitre-detection-strategy` and extended the `detects`
relationship so that it can also originate from detection-strategy
objects, not only from data components. DeTT&CT v2.2.0 was not yet
updated for this change; its loop iterates over every `detects`
relationship and looks up the source in `dc_lookup`, which only contains
data components. The first detection-strategy source encountered raises
a `KeyError`:

```
KeyError: 'x-mitre-detection-strategy--be6a466c-40c6-4611-9b68-7cfcbcb35fb0'
```

The traceback originated from `generate_technique_administration_file`
in `data_source_mapping.py` and surfaced when running the command that
generates the technique administration file from the data-source
administration file:

```
python dettect.py ds -fd data-sources.yaml --yaml
```

**Effect of the patch.** Relationships whose source is not a data
component are skipped. The pre-October-2025 behavior is restored:
data-component -> technique mappings are built as before, and the new
detection-strategy objects are ignored. This is sufficient for the
visibility scoring used in this thesis, which is computed from data
components only.

---

# Part B — Files and directories added

## B.1. `merge_dettect.py` — custom YAML merge script

**Path.** `merge_dettect.py` (root of the DeTT&CT working tree).

**What it does.** Reads two technique administration YAML files and
produces a third one that combines both:

- **Input 1 — `techniques-administration.yaml`.** The draft technique
  administration file built manually from the ArcSight ESM Default
  Content review (Section 4.1). Every reviewed technique has a real
  detection entry (score 1–3) and an empty visibility entry.
- **Input 2 — `techniques-administration-data-sources.yaml`.** The
  technique administration file derived by DeTT&CT from
  `data-sources.yaml` via `python dettect.py ds -fd data-sources.yaml
  --yaml`. Every technique has a real visibility entry and a
  placeholder detection entry (score −1).
- **Output — `techniques-administration-merged.yaml`.** A unified
  technique administration file in which every technique carries both
  detection and visibility entries.

**Reason.** DeTT&CT ships with a built-in command that is documented as
performing this same merge:

```
python dettect.py ds -fd data-sources.yaml -ft techniques-administration.yaml --yaml
```

In the version of DeTT&CT used for this thesis (v2.2.0), the command
did not produce the expected output. The result file retained only the
visibility entries derived from the data sources and dropped the
detection entries supplied through `-ft`. The custom script was written
to recover both sides of the merge.

---

## B.2. `offline-stix/` — local ATT&CK v16 STIX bundle

**Path.** `offline-stix/` (root of the DeTT&CT working tree).

**Contents.**

```
offline-stix/
├── enterprise-attack/
│   └── enterprise-attack.json     (~44 MB, ATT&CK v16)
├── mobile-attack/
│   └── mobile-attack.json
├── ics-attack/
│   └── ics-attack.json
└── index.json
```

**Source.** Downloaded from the `mitre-attack/attack-stix-data`
repository on GitHub (`master` branch).

**Invocation.** All DeTT&CT CLI calls that load ATT&CK data use
`--local-stix-path offline-stix` to point at this bundle instead of the
default TAXII feed:

```
python dettect.py v -ft <yaml> -l --local-stix-path offline-stix
python dettect.py d -ft <yaml> -l --local-stix-path offline-stix
```

**Reason.** ArcSight Default Content tags rules against earlier ATT&CK
versions. ATT&CK v17 (April 2025) reorganized the matrix and removed
or deprecated several technique identifiers used by the default
content. Loading the latest matrix at run time would silently drop
these techniques from the generated layer. Anchoring the analysis to
v16 preserves fidelity with the identifier set the vendor's content was
written against. The choice is revisited in Section 5.4.6.

### B.2.a. Edit inside `enterprise-attack.json` — broken campaign removed

One STIX object was deleted from the enterprise bundle:
`campaign--7e21077d-2589-43a7-a5f9-490061289526` ("HomeLand Justice").
The object carries `first_seen = 2021-05-01` and `last_seen = 2002-09-01`,
which violates the STIX 2.1 validation rule `last_seen >= first_seen`.

Removal script:

```python
import json

with open('offline-stix/enterprise-attack/enterprise-attack.json') as f:
    bundle = json.load(f)

broken_id = 'campaign--7e21077d-2589-43a7-a5f9-490061289526'
bundle['objects'] = [o for o in bundle['objects'] if o.get('id') != broken_id]

with open('offline-stix/enterprise-attack/enterprise-attack.json', 'w') as f:
    json.dump(bundle, f)
```

Without the removal, DeTT&CT crashed during STIX bundle loading with:

```
'last_seen' must be greater than or equal to 'first_seen'
```

The removed object is a campaign description unrelated to any technique
in scope. Campaigns are not referenced by the visibility, detection, or
gap scoring logic, so its removal does not affect any downstream
computation.

This edit is documented here only; it is not referenced directly in the
thesis prose.

---

## Summary

| # | Path | Status | Modification |
|---|---|---|---|
| A.1 | `attack_taxii_client.py` | upstream, patched | `remove_revoked_deprecated` rewritten as no-op |
| A.2 | `generic.py` | upstream, patched | `_convert_stix_techniques_to_dict` guarded against non-data-component sources |
| B.1 | `merge_dettect.py` | added | custom YAML merge script replacing the broken built-in merge |
| B.2 | `offline-stix/` | added | local ATT&CK v16 STIX bundle for `--local-stix-path` |
| B.2.a | `offline-stix/enterprise-attack/enterprise-attack.json` | added bundle, edited | one broken campaign object removed |
