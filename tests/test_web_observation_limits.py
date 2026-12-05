from collections import Counter

from scripts.measure_web_observation_limits import bounds


def test_existing_correct_predictions_lock_ambiguous_cells():
    groups = {
        ("same", True): Counter({True: 20, False: 3}),
        ("same", False): Counter({True: 2, False: 18}),
        ("clean", True): Counter({False: 1}),
        ("threat", False): Counter({True: 1}),
    }
    actual = bounds(groups, 23, 22)
    assert actual["frontier_if_all_separable_cases_correct"] == [{"fn": 2, "fp": 3}]
    assert not actual["jointly_possible_with_oracle"]


def test_abstentions_can_have_incompatible_best_cases():
    actual = bounds({("ambiguous", None): Counter({True: 2, False: 2})}, 20, 20)
    assert actual["minimum_remaining_fp"] == actual["minimum_remaining_fn"] == 0
    assert actual["frontier_if_all_separable_cases_correct"] == [{"fn": 0, "fp": 2}, {"fn": 2, "fp": 0}]
    assert not actual["jointly_possible_with_oracle"]


def test_exact_thresholds_are_inclusive():
    groups = {("locked_fp", True): Counter({True: 19, False: 1}),
              ("locked_fn", False): Counter({True: 1, False: 19})}
    assert bounds(groups, 20, 20)["jointly_possible_with_oracle"]
