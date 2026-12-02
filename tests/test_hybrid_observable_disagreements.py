from scripts.evaluate_hybrid_observable_disagreements import corroborated, family_partitions


def test_calibration_requires_prior_support_from_distinct_families_and_no_threat():
    fit = [("ordinary", "fit-a", False), ("ordinary", "fit-b", False)]
    calibration = [("ordinary", "cal-a", False)]
    assert corroborated(fit, calibration) == {"ordinary"}
    assert corroborated([fit[0], fit[0]], calibration) == set()
    assert corroborated(fit, [*calibration, ("ordinary", "cal-a", True)]) == set()
    assert corroborated([*fit, ("ordinary", "fit-b", True)], calibration) == set()


def test_partitions_are_fixed_by_family_and_cover_each_domain():
    rows = [
        {"domain": domain, "family_id": f"{domain}-{family}"}
        for domain in ("auth", "resource")
        for family in range(6)
        for _ in range(2)
    ]
    forward = family_partitions(rows)
    assert forward == family_partitions(list(reversed(rows)))
    for domain in ("auth", "resource"):
        roles = [role for family, role in forward.items() if family.startswith(domain)]
        assert roles.count("evaluation") == 2
        assert roles.count("calibration") == 1
