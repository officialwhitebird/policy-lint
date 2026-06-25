import json
import sys
from policy_lint.classifier import ClassificationResult

def exit_code_for_classification(classification: str) -> int:
    if classification in ("auto_runnable", "scoped_local"):
        return 0
    elif classification == "owner_gated":
        return 1
    elif classification in ("reject", "forbidden"):
        return 3
    else:
        return 2

def print_classification_result(result: ClassificationResult, use_json: bool):
    exit_code = exit_code_for_classification(result.classification)
    ok = (result.decision == "allow")
    
    if use_json:
        out = {
            "ok": ok,
            "classification": result.classification,
            "decision": result.decision,
            "code": result.code,
            "matched_rule": result.matched_rule,
            "normalized_command": result.normalized_command
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        cls_upper = result.classification.upper()
        print(f"{cls_upper} {result.code}")
        print(f"decision: {result.decision}")
        print(f"matched_rule: {result.matched_rule}")
        print(f"normalized_command: {result.normalized_command}")
        print(f"exit code: {exit_code}")

def print_error(code: str, message: str, use_json: bool):
    # Error codes: policy.invalid, command.input_error
    if use_json:
        out = {
            "ok": False,
            "classification": "error",
            "decision": "reject",
            "code": code,
            "matched_rule": "error",
            "normalized_command": "",
            "error_message": message
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        print(f"ERROR {code}")
        print("decision: reject")
        print("matched_rule: error")
        print("normalized_command: ")
        print(f"error_message: {message}")
        print("exit code: 2")
