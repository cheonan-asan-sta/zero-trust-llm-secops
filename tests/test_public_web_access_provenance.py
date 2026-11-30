from types import SimpleNamespace

import pytest

from scripts import evaluate_public_web_access as access
from scripts import evaluate_public_web_crs_priority as priority
from scripts import evaluate_public_web_target_crs as target
from scripts.evaluate_local_remote_holdout import fingerprint, read, write
from scripts.evaluate_public_web_target_crs import access_labels


@pytest.fixture
def corpus(tmp_path, monkeypatch):
    source = tmp_path / "publisher.json"
    common = {
        "virtual_host_id": 1,
        "client_ip": "192.0.2.10",
        "method": "GET",
        "status": "200",
        "response_bytes": 100,
        "requested_at": "2026-11-26 12:00:00",
    }
    rows = [
        {**common, "path": "/first", "annotation": "benign", "id": 1, "route_id": 1},
        {**common, "path": "/second", "annotation": "flagged", "id": 2, "route_id": 2},
    ]
    write(source, {"requests": rows})
    monkeypatch.setattr(access, "PUBLISHER_SHA", fingerprint(source))
    monkeypatch.setattr(access, "POPULATION", len(rows))
    return SimpleNamespace(source=source, rows=rows, output=tmp_path / "evaluation")


@pytest.mark.parametrize("reordered", [False, True])
def test_scoring_binds_observations_to_publisher_order(corpus, reordered):
    source, output = corpus.source, corpus.output
    access.prepare(source, output)
    observations = output / "observations.json"
    plan_path = output / "plan.json"
    if reordered:
        rows, plan = read(observations), read(plan_path)
        observations.unlink()
        write(observations, rows[::-1])
        plan_path.unlink()
        write(plan_path, {**plan, "observations_sha256": fingerprint(observations)})
    predictions = output / "predictions.json"
    write(predictions, [
        {"ordinal": 1, "before": False, "after": False},
        {"ordinal": 2, "before": True, "after": True},
    ])
    seal = output / "seal.json"
    write(seal, {
        "plan_sha256": fingerprint(plan_path),
        "predictions_sha256": fingerprint(predictions),
        "evaluator_sha256": access.evaluator_sha256(),
    })
    seal_sha = fingerprint(seal)
    if reordered:
        with pytest.raises(ValueError, match="source order"):
            access.score(source, output, seal_sha)
        with pytest.raises(ValueError, match="source order"):
            list(access_labels(source, output, seal_sha))
        assert not (output / "report.json").exists()
    else:
        access.score(source, output, seal_sha)
        assert read(output / "report.json")["after"]["f1"] == 1
        assert list(access_labels(source, output, seal_sha)) == [
            (False, False, "benign"),
            (True, True, "flagged"),
        ]


def test_upstream_publication_is_read_only_once(corpus, monkeypatch):
    original_path_open = type(corpus.source).open
    calls = []

    def track(path, *args, **kwargs):
        if path == corpus.source:
            calls.append(path)
        return original_path_open(path, *args, **kwargs)

    monkeypatch.setattr(type(corpus.source), "open", track)
    assert access.publisher_rows(corpus.source) == corpus.rows
    assert calls == [corpus.source]


def test_capture_seals_the_plan_it_used(corpus, monkeypatch):
    access.prepare(corpus.source, corpus.output)
    plan = corpus.output / "plan.json"
    original_sha = fingerprint(plan)
    monkeypatch.setattr(access, "git", lambda command, *_: b"candidate" if command == "rev-parse" else b"")
    monkeypatch.setattr(access, "WebResidualRefinement", lambda _: None)
    monkeypatch.setattr(access, "SuccessfulPostRefinement", lambda _: None)
    monkeypatch.setattr(access, "forecast", lambda *_: (False, False))

    def load_model():
        plan.write_bytes(plan.read_bytes() + b"\n")
        return SimpleNamespace(web_model=None), {}

    monkeypatch.setattr(access, "frozen_model", load_model)
    access.capture(corpus.output, "candidate")
    seal = corpus.output / "seal.json"
    assert read(seal)["plan_sha256"] == original_sha
    with pytest.raises(ValueError, match="capture seal mismatch"):
        access.score(corpus.source, corpus.output, fingerprint(seal))


def test_evaluator_identity_ignores_checkout_line_endings(tmp_path, monkeypatch):
    evaluator = tmp_path / "evaluator.py"
    monkeypatch.setattr(access, "__file__", str(evaluator))
    evaluator.write_bytes(b"# evaluator\nthreshold = 0.95\n")
    expected = access.evaluator_sha256()
    evaluator.write_bytes(b"# evaluator\r\nthreshold = 0.95\r\n")
    assert access.evaluator_sha256() == expected
    evaluator.write_bytes(b"# evaluator\r\nthreshold = 0.96\r\n")
    assert access.evaluator_sha256() != expected


def test_crs_scoring_checks_consumed_predictions(tmp_path, monkeypatch):
    reference = tmp_path / "reference"
    candidate = tmp_path / "candidate"
    candidate.mkdir()
    predictions = candidate / "target-predictions.jsonl"
    predictions.write_bytes(b'{"ordinal":1,"alert":false}\n')
    seal = candidate / "seal.json"
    write(seal, {
        "observations": 1, "baseline_seal": "baseline", "kind": "access",
        "predictions_sha256": fingerprint(predictions),
    })
    args = SimpleNamespace(source=None, reference=reference, candidate=candidate,
                           output=candidate, kind="access", baseline_seal="baseline",
                           candidate_seal=fingerprint(seal))
    monkeypatch.setattr(target, "access_labels", lambda *_: [(False, False, "benign")])
    monkeypatch.setattr(priority, "observation_lines", lambda _: ["normal observation"])
    predictions.write_bytes(b'{"ordinal":1,"alert":false} \n')
    with pytest.raises(ValueError, match="target prediction population changed"):
        target.score(args)
    assert not (candidate / "report.json").exists()
    args.output = tmp_path / "priority"
    with pytest.raises(ValueError, match="candidate prediction stream changed"):
        priority.capture(args)
    assert not (args.output / "seal.json").exists()
