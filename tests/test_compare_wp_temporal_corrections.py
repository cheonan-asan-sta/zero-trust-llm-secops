import pytest

from scripts.compare_wp_temporal_corrections import distinct_votes, overlay, sealed
from scripts.evaluate_local_remote_holdout import fingerprint, write


def test_union_retains_one_shared_correction_once():
    row = [12, False, None, "group"]
    assert overlay(row, [[12, None, True, "group"]] * 2) == [12, None, True, "group", [True, True]]
    assert overlay(row, [[12, None, None, "group"]])[2] is None


def test_independent_models_with_identical_decisions_count_each_row_once():
    assert distinct_votes(["baseline", "same-digest", "same-digest"], [None, True, True]) == {
        "baseline": None, "same-digest": True,
    }
    with pytest.raises(ValueError, match="different decisions"):
        distinct_votes(["same-digest", "same-digest"], [False, None])


def test_previous_union_can_be_compared_directly_to_new_correction():
    row = [12, True, None, "group"]
    nested = overlay(row, [[12, None, True, "group"], [12, None, None, "group"]])
    assert overlay(row, [nested, [12, None, None, "group"]]) == [12, None, True, "group", [True, None]]
    with pytest.raises(ValueError, match="nested decision"):
        overlay(row, [[12, None, False, "group", [None, True]]])


@pytest.mark.parametrize("items", [
    [[13, None, True, "group"]], [[12, False, True, "group"]], [[12, None, True, "other"]],
    [[12, None, 1, "group"]], [[12, None, True, "group"], [12, None, False, "group"]],
])
def test_incompatible_corrections_rejected(items):
    with pytest.raises(ValueError):
        overlay([12, True, None, "group"], items)


@pytest.mark.parametrize("part", ["plan", "predictions"])
def test_mutated_component_is_rejected(tmp_path, part):
    plan, predictions = tmp_path / "plan.json", tmp_path / "predictions.json"
    write(plan, {"test": "original"})
    write(predictions, [[12, False, True, "group"]])
    write(tmp_path / "seal.json", {"plan_sha256": fingerprint(plan), "prediction_sha256": fingerprint(predictions)})
    sealed(tmp_path)
    (tmp_path / f"{part}.json").write_bytes(b"[]")
    with pytest.raises(ValueError, match="unsealed"):
        sealed(tmp_path)
