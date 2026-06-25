import pytest
import os
import json
from policy_lint.policy import load_and_validate_policy, InvalidPolicyError

def test_load_valid_policy(tmp_path):
    p_data = {
        "schema_version": 1,
        "default_unmatched": {
            "classification": "owner_gated",
            "decision": "pause"
        },
        "precedence": ["forbidden", "default_unmatched"]
    }
    p_file = tmp_path / "policy.json"
    with open(p_file, "w", encoding="utf-8") as f:
        json.dump(p_data, f)
        
    policy = load_and_validate_policy(str(p_file))
    assert policy["schema_version"] == 1
    assert policy["default_unmatched"]["classification"] == "owner_gated"

def test_config_missing():
    with pytest.raises(InvalidPolicyError) as excinfo:
        load_and_validate_policy("nonexistent_policy_file.json")
    assert "not found" in str(excinfo.value)

def test_config_invalid_json(tmp_path):
    p_file = tmp_path / "corrupted.json"
    with open(p_file, "w", encoding="utf-8") as f:
        f.write("{invalid json: }")
        
    with pytest.raises(InvalidPolicyError) as excinfo:
        load_and_validate_policy(str(p_file))
    assert "parse policy JSON" in str(excinfo.value)

def test_config_invalid_schema(tmp_path):
    # Missing required field schema_version
    p_data = {
        "default_unmatched": {
            "classification": "owner_gated",
            "decision": "pause"
        },
        "precedence": []
    }
    p_file = tmp_path / "invalid_schema.json"
    with open(p_file, "w", encoding="utf-8") as f:
        json.dump(p_data, f)
        
    with pytest.raises(InvalidPolicyError) as excinfo:
        load_and_validate_policy(str(p_file))
    assert "Missing required field: 'schema_version'" in str(excinfo.value)
