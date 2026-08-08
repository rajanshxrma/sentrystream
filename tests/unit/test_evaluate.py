"""Unit tests for scoring logic in evaluate.py, against small synthetic
detection-engine outputs so the precision/recall/FPR math is verified
independently of any live pipeline run."""
from sentrystream.evaluate import _confusion, evaluate_brute_force, evaluate_success_after_failures


def test_confusion_matrix_perfect_detection():
    result = _confusion({"a", "b"}, {"a", "b"}, {"a", "b", "c"})
    assert result["tp"] == 2
    assert result["fp"] == 0
    assert result["fn"] == 0
    assert result["tn"] == 1
    assert result["precision"] == 1.0
    assert result["recall"] == 1.0


def test_confusion_matrix_with_false_positive_and_false_negative():
    # predicted {a, x}, actual {a, b}: a is TP, x is FP, b is FN
    result = _confusion({"a", "x"}, {"a", "b"}, {"a", "b", "x", "y"})
    assert result["tp"] == 1
    assert result["fp"] == 1
    assert result["fn"] == 1
    assert result["tn"] == 1
    assert result["precision"] == 0.5
    assert result["recall"] == 0.5


def test_evaluate_brute_force_separates_stuffing_target_from_spray_users():
    all_failure_users = {"admin", "root", "test", "auditor"}
    brute_force_by_threshold = {
        3: [{"user": "admin"}],  # only the credential-stuffing target caught
    }
    result = evaluate_brute_force(brute_force_by_threshold, all_failure_users)
    by3 = result["by_threshold"]["3"]
    assert by3["credential_stuffing_target_detected"] is True
    assert "root" in by3["password_spray_users_missed"]
    assert "test" in by3["password_spray_users_missed"]


def test_evaluate_success_after_failures_flags_typo_as_documented_fp():
    alerts = [{"user": "auditor"}, {"user": "admin"}]
    result = evaluate_success_after_failures(alerts)
    assert result["false_positive_users"] == ["auditor"]
    assert result["true_positive_users"] == ["admin"]
    assert result["false_positive_note"] is not None


def test_evaluate_success_after_failures_no_note_when_no_fp():
    result = evaluate_success_after_failures([{"user": "admin"}])
    assert result["false_positive_users"] == []
    assert result["false_positive_note"] is None
