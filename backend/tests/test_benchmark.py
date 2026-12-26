from pathlib import Path

from app.db.models import Confidence, Finding, FindingStatus, Severity
from engine.benchmark import (
    DEFAULT_EXPECTED_PATH,
    evaluate_benchmark_results,
    format_benchmark_table,
    load_expected_yaml,
    merge_benchmark_rows,
)


def test_expected_yaml_loads_all_three_labs() -> None:
    data = load_expected_yaml(DEFAULT_EXPECTED_PATH)
    targets = data["targets"]
    assert {"vampi", "dvga", "crapi"}.issubset(targets.keys())
    for key in ("vampi", "dvga", "crapi"):
        assert targets[key]["base_url"].startswith("http://")
        assert len(targets[key]["expectations"]) >= 3


def test_evaluate_and_format_benchmark_table_penalizes_noisy_checks() -> None:
    expectations = [
        {"check_id": "bola", "endpoint": "/books/v1/{book}", "expected": True},
        {"check_id": "rate_limit", "endpoint": "/users/v1/login", "expected": True},
        {"check_id": "auth_missing", "endpoint": "/users/v1", "expected": False},
    ]
    findings = [
        Finding(
            check_id="bola",
            title="Broken Object Level Authorization on /books/v1/{book}",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            description="Leaked book secret",
            status=FindingStatus.OPEN,
            fingerprint="fp-1",
        ),
        # Noisy extra finding on an unexpected endpoint must penalize bola precision.
        Finding(
            check_id="bola",
            title="Broken Object Level Authorization on /other/{id}",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            description="Noisy extra finding",
            status=FindingStatus.OPEN,
            fingerprint="fp-1b",
        ),
        Finding(
            check_id="auth_missing",
            title="Missing authentication on GET /users/v1",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            description="False positive on public listing",
            status=FindingStatus.OPEN,
            fingerprint="fp-2",
        ),
    ]

    per_target = evaluate_benchmark_results(expectations, findings)
    merged = merge_benchmark_rows([per_target])
    by_id = {r.check_id: r for r in merged}

    assert by_id["bola"].tp == 1
    assert by_id["bola"].fp == 1
    assert by_id["bola"].fn == 0
    assert by_id["bola"].precision == 0.5
    assert by_id["bola"].recall == 1.0
    assert by_id["bola"].detection_rate == 1.0

    assert by_id["rate_limit"].tp == 0
    assert by_id["rate_limit"].fn == 1
    assert by_id["rate_limit"].detection_rate == 0.0

    assert by_id["auth_missing"].fp == 1
    assert by_id["auth_missing"].tn == 0
    assert by_id["auth_missing"].precision == 0.0

    table = format_benchmark_table(merged)
    for col in ("check", "TP", "FP", "FN", "TN", "Det. Rate", "Precision", "Recall", "OVERALL"):
        assert col in table
    assert Path(DEFAULT_EXPECTED_PATH).is_file()
