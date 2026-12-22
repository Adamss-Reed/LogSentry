"""Optional evaluation of detections against a row-labelled CSV."""
from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

from .config import Config
from .parsers import row_to_event
from .pipeline import analyse
from .utils import first_value

POSITIVE = {"1", "true", "yes", "malicious", "positive", "attack"}
NEGATIVE = {"0", "false", "no", "benign", "negative", "normal"}


def evaluate_labels(path: Path, cfg: Config | None = None) -> dict[str, Any]:
    """Each CSV row maps to one event; a row counts as detected if any alert covers it."""
    cfg = cfg or Config()
    try:
        with Path(path).open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames:
                return {"error": "Label CSV is missing a header row", "dataset": Path(path).name}
            rows = list(reader)
    except OSError as exc:
        return {"error": str(exc), "dataset": Path(path).name}

    events = [row_to_event(row, str(path)) for row in rows]
    alerts = analyse(events, cfg)
    flagged = {index for alert in alerts for index in alert["event_indices"]}
    tp = fp = tn = fn = skipped = 0
    for index, row in enumerate(rows):
        label = str(first_value(row, ("label", "ground_truth", "is_malicious")) or "").strip().lower()
        if label not in POSITIVE | NEGATIVE:
            skipped += 1
            continue
        detected = index in flagged
        if label in POSITIVE:
            tp += int(detected)
            fn += int(not detected)
        else:
            fp += int(detected)
            tn += int(not detected)

    def ratio(numerator: int, denominator: int) -> float | None:
        return numerator / denominator if denominator else None

    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    f1 = (2 * precision * recall / (precision + recall)
          if precision is not None and recall is not None and precision + recall else None)
    return {
        "dataset": Path(path).name, "evaluated_rows": tp + fp + tn + fn, "skipped_rows": skipped,
        "true_positive": tp, "false_positive": fp, "true_negative": tn, "false_negative": fn,
        "precision": precision, "recall": recall, "f1_score": f1,
        "false_positive_rate": ratio(fp, fp + tn),
        "note": "Metrics describe this labelled dataset only; they do not establish "
                "real-world detection performance.",
    }
