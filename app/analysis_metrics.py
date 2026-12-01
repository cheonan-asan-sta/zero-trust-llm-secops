from typing import get_args

from prometheus_client import Counter, Histogram

from app.models import HybridFallbackReason

ANALYSIS_PHASE_DURATION = Histogram(
    "secops_analysis_phase_duration_seconds",
    "Elapsed time by stage of analysis and structured model response handling",
    ("phase",),
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 2.5, 3, 4, 5, 10, 30),
)

HYBRID_ANALYSIS_ROUTES = Counter(
    "secops_hybrid_analysis_routes",
    "Hybrid decision routes recorded in the analysis audit store",
    ("state", "fallback_reason"),
)
HYBRID_ANALYSIS_ROUTES.labels("rule_only", "none")
HYBRID_ANALYSIS_ROUTES.labels("model_reviewed", "none")
for reason in get_args(HybridFallbackReason):
    HYBRID_ANALYSIS_ROUTES.labels("rule_fallback", reason)
