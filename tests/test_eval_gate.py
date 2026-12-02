from __future__ import annotations

from knowgate.eval.runner import check_release_gate, run_benchmark


def test_extensible_jsonl_eval_gate_80_cases() -> None:
    naive, kg, gate_cfg = run_benchmark(suite="eng_ops")

    assert kg.total >= 80, f"Expected at least 80 eval cases, got {kg.total}"
    violations = check_release_gate(kg, gate_cfg)
    assert violations == [], f"Release gate failed: {violations}; failures={kg.failures}"

    assert naive.acl_leak_rate > kg.acl_leak_rate
    assert kg.passed > naive.passed
