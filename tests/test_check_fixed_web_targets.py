import pytest

from scripts.check_fixed_web_targets import ait_view, assess, consistent_delta, safe


def example(tp, fp, fn, tn):
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "population": tp + fp + fn + tn,
            "precision": tp / (tp + fp) if tp + fp else None, "recall": tp / (tp + fn),
            "f1": 2 * tp / (2 * tp + fp + fn), "false_positive_rate": fp / (fp + tn)}


def test_exact_thresholds_and_first_integer_below():
    assert assess(example(95, 5, 5, 95), (100, 100))["all_targets"]
    worth = assess(example(94, 6, 6, 94), (100, 100))
    assert not worth["all_targets"]
    assert worth["minimum_new_detections_for_recall"] == worth["false_positives_to_clear_at_minimum_new_detections"] == 1


def test_active_onion_precision_and_fpr_have_different_denominators():
    summary = assess(example(6295, 693, 103, 74841), (6398, 75534))
    assert summary["minimum_new_detections_for_recall"] == 0
    assert summary["false_positives_to_clear_at_minimum_new_detections"] == 362
    assert summary["minimum_false_positives_to_clear_even_if_all_threats_found"] == 357


def test_population_and_metric_inconsistencies_are_rejected():
    c = example(94, 6, 6, 94)
    with pytest.raises(ValueError, match="population"):
        assess(c, (99, 101))
    with pytest.raises(ValueError, match="precision"):
        assess({**c, "precision": .95}, (100, 100))
    assert not safe({"lost": 1, "new_false_positives": 0}, "lost")


def test_claimed_row_deltas_must_reconcile_with_confusion_counts():
    before = example(90, 10, 10, 90)
    after = example(95, 5, 5, 95)
    consistent_delta(before, after, gained=5, lost=0, cleared=5, added=0)
    with pytest.raises(ValueError, match="row changes"):
        consistent_delta(before, after, gained=5, lost=0, cleared=4, added=0)


def test_recovering_a_previously_undecided_normal_row_preserves_detection():
    view = {"before": {**example(95, 6, 5, 94), "inference_errors": 1},
            "candidate": {**example(95, 5, 5, 95), "inference_errors": 0},
            "lost_existing_detections": 0, "new_false_positives": 0, "removed_false_positives": 1}
    assert ait_view(view, (100, 100))["no_regression"]
    view["candidate"]["inference_errors"] = 2
    assert not ait_view(view, (100, 100))["no_regression"]
