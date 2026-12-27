from backend.app.services.policy_engine import evaluate_policy


VALID_STATUSES = {"PASS", "FAIL", "UNVERIFIED"}


def evaluate_verification_batch(policies, contexts):
    results = []

    for policy in policies:
        policy_data = {
            "id": policy.policy_uid,
            "name": policy.name,
            "type": policy.policy_type,
            "enabled": policy.enabled,
            **(policy.config or {}),
        }

        context = contexts.get(policy.policy_uid)

        if not policy.enabled:
            result = {
                "status": "UNVERIFIED",
                "reason": "Policy is disabled.",
                "evidence": {},
            }
        elif context is None:
            result = {
                "status": "UNVERIFIED",
                "reason": "No verification context was supplied.",
                "evidence": {},
            }
        else:
            try:
                evaluation = evaluate_policy(policy_data, context)
                status = evaluation.get("status", "UNVERIFIED").upper()

                if status not in VALID_STATUSES:
                    status = "UNVERIFIED"

                result = {
                    "status": status,
                    "reason": evaluation.get("reason", "Policy evaluated."),
                    "evidence": {
                        "evaluation": evaluation,
                        "context_simulation": True,
                    },
                }
            except (ValueError, TypeError, KeyError) as exc:
                result = {
                    "status": "UNVERIFIED",
                    "reason": f"Evaluation could not be completed: {exc}",
                    "evidence": {},
                }

        results.append({
            "policy_uid": policy.policy_uid,
            "policy_name": policy.name,
            "policy_type": policy.policy_type,
            **result,
        })

    counts = {
        status.lower(): sum(
            result["status"] == status for result in results
        )
        for status in VALID_STATUSES
    }

    if counts["fail"] > 0:
        overall = "FAIL"
    elif counts["unverified"] > 0:
        overall = "UNVERIFIED"
    else:
        overall = "PASS"

    return {
        "status": overall,
        "total": len(results),
        "passed": counts["pass"],
        "failed": counts["fail"],
        "unverified": counts["unverified"],
        "results": results,
        "execution_type": "context_simulation",
        "live_api_test_performed": False,
    }
