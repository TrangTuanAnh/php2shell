"""Offline evaluation of access log detection cases against labeled examples."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Iterable

from php2shell.defense.log_analyzer import CASE_IDS, DETECTORS, parse_access_log_line
from php2shell.utils.package_data import package_data_file


@dataclass(frozen=True)
class EvaluationMetrics:
    true_positive: int
    false_positive: int
    false_negative: int
    true_negative: int

    @property
    def precision(self) -> float:
        predicted_positive = self.true_positive + self.false_positive
        return self.true_positive / predicted_positive if predicted_positive else 0.0

    @property
    def recall(self) -> float:
        actual_positive = self.true_positive + self.false_negative
        return self.true_positive / actual_positive if actual_positive else 0.0

    def to_dict(self) -> dict[str, int | float]:
        return {
            "true_positive": self.true_positive,
            "false_positive": self.false_positive,
            "false_negative": self.false_negative,
            "true_negative": self.true_negative,
            "precision": self.precision,
            "recall": self.recall,
        }


def evaluation_resource_text() -> str:
    resource = package_data_file(
        ("logs", "evaluation.jsonl"), ("examples", "logs", "evaluation.jsonl")
    )
    return resource.read_text(encoding="utf-8")


def evaluate_dataset(
    dataset_lines: Iterable[str] | None = None,
    case_ids: tuple[str, ...] = CASE_IDS,
) -> dict[str, EvaluationMetrics]:
    if dataset_lines is None:
        dataset_lines = evaluation_resource_text().splitlines()

    counts = {case_id: [0, 0, 0, 0] for case_id in case_ids}
    for line_number, line in enumerate(dataset_lines, start=1):
        if not line.strip():
            continue
        try:
            sample = json.loads(line)
            log_entry = sample["log"]
            labels = sample["labels"]
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise ValueError(f"Invalid evaluation sample on line {line_number}") from exc

        if not isinstance(log_entry, str) or not isinstance(labels, dict):
            raise ValueError(f"Invalid evaluation sample on line {line_number}")

        entry = parse_access_log_line(log_entry, line_number)
        if entry is None:
            raise ValueError(
                f"Invalid Apache access log in evaluation sample on line {line_number}"
            )

        for case_id in case_ids:
            expected = labels.get(case_id)
            if not isinstance(expected, bool):
                raise ValueError(
                    f"Missing boolean label for {case_id} on evaluation sample line {line_number}"
                )
            predicted = DETECTORS[case_id](entry) is not None
            if expected and predicted:
                counts[case_id][0] += 1
            elif not expected and predicted:
                counts[case_id][1] += 1
            elif expected:
                counts[case_id][2] += 1
            else:
                counts[case_id][3] += 1

    return {
        case_id: EvaluationMetrics(*case_counts)
        for case_id, case_counts in counts.items()
    }
