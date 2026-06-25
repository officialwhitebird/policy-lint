import json
import os

class InvalidPolicyError(Exception):
    pass

def validate_string_list(data, parent_key, list_key):
    if list_key in data:
        val = data[list_key]
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            raise InvalidPolicyError(f"'{parent_key}.{list_key}' must be a list of strings")

def load_and_validate_policy(policy_path: str) -> dict:
    if not os.path.exists(policy_path):
        raise InvalidPolicyError(f"Policy file not found: {policy_path}")
        
    try:
        with open(policy_path, 'r', encoding='utf-8') as f:
            policy = json.load(f)
    except json.JSONDecodeError as e:
        raise InvalidPolicyError(f"Failed to parse policy JSON: {e}")
    except Exception as e:
        raise InvalidPolicyError(f"Failed to read policy file: {e}")
        
    if not isinstance(policy, dict):
        raise InvalidPolicyError("Policy must be a JSON object")
        
    # Required top-level fields
    if "schema_version" not in policy:
        raise InvalidPolicyError("Missing required field: 'schema_version'")
    if not isinstance(policy["schema_version"], int):
        raise InvalidPolicyError("'schema_version' must be an integer")
        
    if "default_unmatched" not in policy:
        raise InvalidPolicyError("Missing required field: 'default_unmatched'")
    def_unmatched = policy["default_unmatched"]
    if not isinstance(def_unmatched, dict):
        raise InvalidPolicyError("'default_unmatched' must be an object")
    if "classification" not in def_unmatched or "decision" not in def_unmatched:
        raise InvalidPolicyError("'default_unmatched' must contain 'classification' and 'decision'")
    if not isinstance(def_unmatched["classification"], str) or not isinstance(def_unmatched["decision"], str):
        raise InvalidPolicyError("'default_unmatched' values must be strings")
        
    if "precedence" not in policy:
        raise InvalidPolicyError("Missing required field: 'precedence'")
    if not isinstance(policy["precedence"], list) or not all(isinstance(x, str) for x in policy["precedence"]):
        raise InvalidPolicyError("'precedence' must be a list of strings")
        
    # Optional match settings
    if "match" in policy:
        match_cfg = policy["match"]
        if not isinstance(match_cfg, dict):
            raise InvalidPolicyError("'match' must be an object")
        if "case_sensitive" in match_cfg and not isinstance(match_cfg["case_sensitive"], bool):
            raise InvalidPolicyError("'match.case_sensitive' must be a boolean")
        if "collapse_internal_whitespace" in match_cfg and not isinstance(match_cfg["collapse_internal_whitespace"], bool):
            raise InvalidPolicyError("'match.collapse_internal_whitespace' must be a boolean")
        if "command_normalization" in match_cfg:
            norm_cfg = match_cfg["command_normalization"]
            if not isinstance(norm_cfg, dict):
                raise InvalidPolicyError("'match.command_normalization' must be an object")
            if "canonicalize_python_m_pip" in norm_cfg and not isinstance(norm_cfg["canonicalize_python_m_pip"], bool):
                raise InvalidPolicyError("'match.command_normalization.canonicalize_python_m_pip' must be a boolean")
            if "canonical_pip_token" in norm_cfg and not isinstance(norm_cfg["canonical_pip_token"], str):
                raise InvalidPolicyError("'match.command_normalization.canonical_pip_token' must be a string")
                
    # Validate auto_runnable
    if "auto_runnable" in policy:
        ar = policy["auto_runnable"]
        if not isinstance(ar, dict):
            raise InvalidPolicyError("'auto_runnable' must be an object")
        validate_string_list(ar, "auto_runnable", "command_prefixes")
        
    # Validate scoped_local
    if "scoped_local" in policy:
        sl = policy["scoped_local"]
        if not isinstance(sl, dict):
            raise InvalidPolicyError("'scoped_local' must be an object")
        validate_string_list(sl, "scoped_local", "command_prefixes")
        if "required_flag_rules" in sl:
            rules = sl["required_flag_rules"]
            if not isinstance(rules, list):
                raise InvalidPolicyError("'scoped_local.required_flag_rules' must be a list")
            for idx, r in enumerate(rules):
                if not isinstance(r, dict):
                    raise InvalidPolicyError(f"'scoped_local.required_flag_rules[{idx}]' must be an object")
                if "name" not in r:
                    raise InvalidPolicyError(f"Missing 'name' in rule at index {idx}")
                if not isinstance(r["name"], str):
                    raise InvalidPolicyError(f"Rule name must be a string at index {idx}")
                if "command_contains_all" not in r:
                    raise InvalidPolicyError(f"Missing 'command_contains_all' in rule '{r['name']}'")
                validate_string_list(r, f"scoped_local.required_flag_rules[{r['name']}]", "command_contains_all")
                if "command_excludes_any" in r:
                    validate_string_list(r, f"scoped_local.required_flag_rules[{r['name']}]", "command_excludes_any")
                if "editable_target_exact" in r and not isinstance(r["editable_target_exact"], str):
                    raise InvalidPolicyError(f"'editable_target_exact' must be a string in rule '{r['name']}'")
                if "allow_extra_positional_args" in r and not isinstance(r["allow_extra_positional_args"], bool):
                    raise InvalidPolicyError(f"'allow_extra_positional_args' must be a boolean in rule '{r['name']}'")
                if "classification" not in r or "decision" not in r:
                    raise InvalidPolicyError(f"Missing 'classification' or 'decision' in rule '{r['name']}'")
                if not isinstance(r["classification"], str) or not isinstance(r["decision"], str):
                    raise InvalidPolicyError(f"Rule outcomes must be strings in rule '{r['name']}'")
                    
    # Validate owner_gated
    if "owner_gated" in policy:
        og = policy["owner_gated"]
        if not isinstance(og, dict):
            raise InvalidPolicyError("'owner_gated' must be an object")
        validate_string_list(og, "owner_gated", "command_prefixes")
        if "normalized_patterns" in og:
            patterns = og["normalized_patterns"]
            if not isinstance(patterns, list):
                raise InvalidPolicyError("'owner_gated.normalized_patterns' must be a list")
            for idx, p in enumerate(patterns):
                if not isinstance(p, dict):
                    raise InvalidPolicyError(f"'owner_gated.normalized_patterns[{idx}]' must be an object")
                if "name" not in p:
                    raise InvalidPolicyError(f"Missing 'name' in pattern at index {idx}")
                if not isinstance(p["name"], str):
                    raise InvalidPolicyError(f"Pattern name must be a string at index {idx}")
                if "canonical_command_prefix" not in p:
                    raise InvalidPolicyError(f"Missing 'canonical_command_prefix' in pattern '{p['name']}'")
                if not isinstance(p["canonical_command_prefix"], str):
                    raise InvalidPolicyError(f"'canonical_command_prefix' must be a string in pattern '{p['name']}'")
                if "classification" not in p or "decision" not in p:
                    raise InvalidPolicyError(f"Missing 'classification' or 'decision' in pattern '{p['name']}'")
                if not isinstance(p["classification"], str) or not isinstance(p["decision"], str):
                    raise InvalidPolicyError(f"Pattern outcomes must be strings in pattern '{p['name']}'")
                if "unless_all_required_flags_rule_matches" in p and not isinstance(p["unless_all_required_flags_rule_matches"], str):
                    raise InvalidPolicyError(f"'unless_all_required_flags_rule_matches' must be a string in pattern '{p['name']}'")
                    
    # Validate reject
    if "reject" in policy:
        rej = policy["reject"]
        if not isinstance(rej, dict):
            raise InvalidPolicyError("'reject' must be an object")
        validate_string_list(rej, "reject", "path_patterns")
        
    # Validate forbidden
    if "forbidden" in policy:
        fb = policy["forbidden"]
        if not isinstance(fb, dict):
            raise InvalidPolicyError("'forbidden' must be an object")
        validate_string_list(fb, "forbidden", "command_prefixes")
        
    return policy
