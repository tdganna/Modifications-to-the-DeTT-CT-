#!/usr/bin/env python3
"""
Merge DeTT&CT techniques-administration files.

Visibility comments are set accordingly to avoid misclassifying uncovered
techniques as blind spots.
"""

import sys
from datetime import datetime
from ruamel.yaml import YAML

DRAFT_PATH = sys.argv[1] if len(sys.argv) > 1 else "techniques-administration.yaml"
AUTO_PATH  = sys.argv[2] if len(sys.argv) > 2 else "techniques-administration-data-sources.yaml"
OUT_PATH   = sys.argv[3] if len(sys.argv) > 3 else "techniques-administration-merged.yaml"

yaml = YAML()
yaml.preserve_quotes = True
yaml.width = 4096
yaml.indent(mapping=2, sequence=2, offset=0)

with open(DRAFT_PATH) as f:
    draft = yaml.load(f)
with open(AUTO_PATH) as f:
    auto = yaml.load(f)

draft_by_id = {t["technique_id"]: t for t in draft["techniques"]}
auto_by_id  = {t["technique_id"]: t for t in auto["techniques"]}

all_ids = sorted(set(draft_by_id) | set(auto_by_id))
today_iso = datetime.utcnow().strftime("%Y-%m-%dT00:00:00.000Z")


def empty_detection():
    return [{
        "applicable_to": ["all"],
        "location": [""],
        "comment": "",
        "score_logbook": [{"date": today_iso, "score": -1, "comment": ""}],
    }]


def visibility_for_uncovered():
    return [{
        "applicable_to": ["all"],
        "comment": "Technique not covered: no data source mapped and no detection rule.",
        "score_logbook": [{"date": today_iso, "score": 0, "comment": "", "auto_generated": False}],
    }]


def visibility_for_blind_spot():
    return [{
        "applicable_to": ["all"],
        "comment": "No data source mapped to this technique - blind spot (rule cannot fire).",
        "score_logbook": [{"date": today_iso, "score": 0, "comment": "", "auto_generated": False}],
    }]


def detection_score_of(detection_block):
    """Return the highest detection score across all entries, or -1 if absent."""
    if not detection_block:
        return -1
    scores = []
    for entry in detection_block:
        for log in entry.get("score_logbook", []):
            scores.append(log.get("score", -1))
    return max(scores) if scores else -1


merged_techniques = []
counters = {"real_both": 0, "opportunity_gap": 0, "blind_spot": 0, "uncovered": 0}

for tid in all_ids:
    d_entry = draft_by_id.get(tid)
    a_entry = auto_by_id.get(tid)
    name = (d_entry or a_entry).get("technique_name", "")

    # Pick detection
    if d_entry and d_entry.get("detection"):
        detection = d_entry["detection"]
    elif a_entry and a_entry.get("detection"):
        detection = a_entry["detection"]
    else:
        detection = empty_detection()

    det_score = detection_score_of(detection)
    has_real_detection = det_score >= 1

    # Pick visibility
    if a_entry and a_entry.get("visibility"):
        visibility = a_entry["visibility"]
        # has real visibility from data sources
        if has_real_detection:
            counters["real_both"] += 1
        else:
            counters["opportunity_gap"] += 1
    else:
        # No data source mapped — distinguish blind spot from uncovered
        if has_real_detection:
            visibility = visibility_for_blind_spot()
            counters["blind_spot"] += 1
        else:
            visibility = visibility_for_uncovered()
            counters["uncovered"] += 1

    merged_techniques.append({
        "technique_id": tid,
        "technique_name": name,
        "detection": detection,
        "visibility": visibility,
    })

merged = {
    "version": draft.get("version", 1.2),
    "file_type": "technique-administration",
    "name": draft.get("name", "Merged"),
    "domain": draft.get("domain", "enterprise-attack"),
    "platform": draft.get("platform", []),
    "techniques": merged_techniques,
}

with open(OUT_PATH, "w") as f:
    yaml.dump(merged, f)


