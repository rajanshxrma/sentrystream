"""Scores the detection engine's output against known ground truth (which
usernames/User-Agents the generators used - see config.SSH_USER_CLASS and
config.UA_BENIGN/UA_ATTACK) and writes results/report.json. Every number in
here comes from a real OpenSearch query result or a real alert list
produced by detection/engine.py against a real pipeline run - nothing is
computed in the abstract.
"""
import json
import os

from sentrystream import config

CREDENTIAL_STUFFING_TARGET = "admin"


def _confusion(predicted_positive: set, actual_positive: set, universe: set) -> dict:
    tp = len(predicted_positive & actual_positive)
    fp = len(predicted_positive - actual_positive)
    fn = len(actual_positive - predicted_positive)
    tn = len(universe - predicted_positive - actual_positive)
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    fpr = fp / (fp + tn) if (fp + tn) else None
    f1 = (2 * precision * recall / (precision + recall)) if precision and recall and (precision + recall) else None
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision, "recall": recall, "f1": f1, "fpr": fpr,
    }


def evaluate_brute_force(brute_force_by_threshold: dict, all_failure_users: set) -> dict:
    attack_users = {u for u, c in config.SSH_USER_CLASS.items() if c == "attack"} & all_failure_users
    benign_users = {u for u, c in config.SSH_USER_CLASS.items() if c != "attack"} & all_failure_users
    universe = attack_users | benign_users

    spray_users = attack_users - {CREDENTIAL_STUFFING_TARGET}

    per_threshold = {}
    for threshold, alerts in brute_force_by_threshold.items():
        alerted_users = {a["user"] for a in alerts}
        per_threshold[str(threshold)] = {
            "alerted_users": sorted(alerted_users),
            "overall": _confusion(alerted_users, attack_users, universe),
            "credential_stuffing_target_detected": CREDENTIAL_STUFFING_TARGET in alerted_users,
            "password_spray_users_detected": sorted(alerted_users & spray_users),
            "password_spray_users_missed": sorted(spray_users - alerted_users),
        }
    return {
        "attack_users_seen": sorted(attack_users),
        "benign_users_seen": sorted(benign_users),
        "by_threshold": per_threshold,
    }


def evaluate_success_after_failures(alerts: list[dict]) -> dict:
    alerted_users = {a["user"] for a in alerts}
    attack_related = alerted_users & {u for u, c in config.SSH_USER_CLASS.items() if c == "attack"}
    benign_false_positives = alerted_users & {u for u, c in config.SSH_USER_CLASS.items() if c == "benign_typo"}
    return {
        "alerted_users": sorted(alerted_users),
        "true_positive_users": sorted(attack_related),
        "false_positive_users": sorted(benign_false_positives),
        "false_positive_note": (
            "auditor is a real account performing a real (simulated) password typo-then-correct "
            "recovery, not an attack. The rule can't distinguish that from a successful brute force "
            "without more context (e.g. source reputation, MFA state) than a raw auth log carries."
            if benign_false_positives else None
        ),
    }


def evaluate_web_rule(alerts: list[dict], blocked_upstream: int = 0) -> dict:
    attack_alerts = [a for a in alerts if a.get("user_agent") == config.UA_ATTACK]
    benign_alerts = [a for a in alerts if a.get("user_agent") == config.UA_BENIGN]
    result = {
        "total_alerts": len(alerts),
        "true_positive_alerts": len(attack_alerts),
        "false_positive_alerts": len(benign_alerts),
        "false_positive_examples": [
            {"path": a.get("path"), "user_agent": a.get("user_agent")} for a in benign_alerts
        ],
    }
    if blocked_upstream:
        result["attack_requests_blocked_upstream_by_nginx"] = blocked_upstream
        result["note"] = (
            f"{blocked_upstream} attack requests never reached the Sigma rule at all: nginx's own "
            "request-line parser rejected them with a bare 400 before $request_uri was populated, "
            "so the payload was never logged. Detection coverage here is bounded by what the "
            "upstream server chooses to log, not by the rule."
        )
    return result


def build_report(detection_result: dict) -> dict:
    all_failure_users = {e["user"] for e in detection_result["auth_failures"]}

    report = {
        "pipeline": {
            "ingested_auth_events": len(detection_result["auth_failures"]) + len(detection_result["auth_successes"]),
            "ingested_web_events": None,  # filled in by run script from the web index count
            "auth_failures": len(detection_result["auth_failures"]),
            "auth_successes": len(detection_result["auth_successes"]),
        },
        "rules_executed": list(detection_result["queries"].keys()),
        "rule_queries": detection_result["queries"],
        "ssh_brute_force_threshold_ablation": evaluate_brute_force(
            detection_result["brute_force_by_threshold"], all_failure_users
        ),
        "ssh_success_after_failures": evaluate_success_after_failures(detection_result["success_after_failures"]),
        "web_path_traversal": evaluate_web_rule(
            detection_result["traversal_alerts"],
            blocked_upstream=len(detection_result.get("web_blocked_upstream", [])),
        ),
        "web_sqli_keywords": evaluate_web_rule(detection_result["sqli_alerts"]),
        "total_alerts_indexed": detection_result["total_alerts_indexed"],
    }
    return report


def write_report(report: dict, path: str | None = None) -> str:
    path = path or os.path.join(os.path.dirname(__file__), "..", "..", "results", "report.json")
    path = os.path.abspath(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(report, f, indent=2, sort_keys=True)
    return path
