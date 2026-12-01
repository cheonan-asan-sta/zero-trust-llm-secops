import asyncio

import httpx
import pytest
from openai import APIConnectionError, APIStatusError

from app.analyzers import provider_circuit
from app.analyzers.hybrid import HybridAnalyzer, capture_hybrid_routing
from app.analyzers.rule_based import RuleBasedAnalyzer
from app.config import Settings
from app.scenarios import synthetic_events


def make_analyzer(model, threshold=2):
    return HybridAnalyzer(Settings(
        _env_file=None, hybrid_review_all=True, hybrid_llm_timeout_seconds=5,
        hybrid_provider_failure_threshold=threshold, hybrid_provider_cooldown_seconds=30,
    ), llm=model)


async def assess(analyzer, event_id):
    event = synthetic_events()[0].model_copy(update={"event_id": event_id, "ground_truth": None})
    with capture_hybrid_routing() as read_route:
        result = await analyzer.analyze(event)
        return read_route(), result


class LocalProvider:
    def __init__(self) -> None:
        self.calls = []
        self.waiting = asyncio.Event()
        self.release = asyncio.Event()

    async def analyze(self, event):
        self.calls.append(event.event_id)
        if event.event_id.startswith("late-"):
            self.waiting.set()
            await self.release.wait()
        if event.event_id.startswith("timeout-"):
            raise TimeoutError("synthetic model timeout")
        return RuleBasedAnalyzer().assess(event)


def test_provider_cooldown_ignores_in_flight_success_and_admits_one_recovery_probe(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(provider_circuit, "monotonic", lambda: clock[0])

    async def run():
        model = LocalProvider()
        analyzer = make_analyzer(model)
        old = asyncio.create_task(assess(analyzer, "late-before-failure"))
        await model.waiting.wait()
        for i in range(2):
            route, result = await assess(analyzer, f"timeout-{i}")
            assert route.fallback_reason == "timeout"
            assert result.requires_human_review
        model.release.set()
        route, _ = await old
        assert route.state == "model_reviewed"
        clock[0] = 129.9
        route, fallback = await assess(analyzer, "held-before-retry")
        assert route.fallback_reason == "provider_cooldown"
        assert fallback.requires_human_review
        assert len(model.calls) == 3

        clock[0] = 130.0
        model.waiting.clear()
        model.release.clear()
        recovery = asyncio.create_task(assess(analyzer, "late-recovery"))
        await model.waiting.wait()
        standby = await asyncio.gather(*(
            assess(analyzer, f"hold-during-probe-{i}") for i in range(12)
        ))
        assert all(route.fallback_reason == "provider_cooldown" for route, _ in standby)
        assert len(model.calls) == 4
        model.release.set()
        route, _ = await recovery
        assert route.state == "model_reviewed"
        route, _ = await assess(analyzer, "normal-after-recovery")
        assert route.state == "model_reviewed"
        assert len(model.calls) == 5

    asyncio.run(run())


def test_failed_probe_waits_again_and_cancellation_releases_the_probe(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(provider_circuit, "monotonic", lambda: clock[0])

    async def run():
        model = LocalProvider()
        analyzer = make_analyzer(model, threshold=1)
        await assess(analyzer, "timeout-initial")
        clock[0] = 30.0
        route, _ = await assess(analyzer, "timeout-probe")
        assert route.fallback_reason == "timeout"
        clock[0] += 1
        route, _ = await assess(analyzer, "blocked-after-failure")
        assert route.fallback_reason == "provider_cooldown"

        clock[0] = 60.0
        probe = asyncio.create_task(assess(analyzer, "late-cancelled-probe"))
        await model.waiting.wait()
        probe.cancel()
        with pytest.raises(asyncio.CancelledError):
            await probe
        route, _ = await assess(analyzer, "another-recovery")
        assert route.state == "model_reviewed"
        assert model.calls == ["timeout-initial", "timeout-probe", "late-cancelled-probe", "another-recovery"]

    asyncio.run(run())


@pytest.mark.parametrize(("status", "waits"), [(429, True), (503, True), (401, False), (422, False)])
def test_only_provider_availability_errors_trigger_cooldown(status, waits):
    class WithoutNetwork:
        async def analyze(self, event):
            if event.event_id == "initial":
                request = httpx.Request("POST", "http://localhost/")
                raise APIStatusError("synthetic", response=httpx.Response(status, request=request), body=None)
            return RuleBasedAnalyzer().assess(event)

    async def run():
        analyzer = make_analyzer(WithoutNetwork(), threshold=1)
        route, _ = await assess(analyzer, "initial")
        assert route.fallback_reason == "provider_error"
        route, _ = await assess(analyzer, "next")
        assert route.fallback_reason == ("provider_cooldown" if waits else None)

    asyncio.run(run())


def test_default_keeps_attempting_provider_and_success_breaks_failure_streak():
    class WithoutNetwork:
        async def analyze(self, event):
            if event.event_id != "ok":
                raise APIConnectionError(request=httpx.Request("POST", "http://localhost/"))
            return RuleBasedAnalyzer().assess(event)

    async def run():
        for threshold in (0, 2):
            analyzer = make_analyzer(WithoutNetwork(), threshold)
            for name in ("initial", "ok", "next", "another"):
                route, _ = await assess(analyzer, name)
                assert route.fallback_reason == (None if name == "ok" else "provider_error")
            route, _ = await assess(analyzer, "after-two")
            assert route.fallback_reason == ("provider_cooldown" if threshold else "provider_error")

    asyncio.run(run())
