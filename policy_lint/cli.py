import argparse
import sys
import os
from policy_lint.policy import load_and_validate_policy, InvalidPolicyError
from policy_lint.classifier import Classifier, ClassificationResult
from policy_lint.output import print_classification_result, print_error, exit_code_for_classification

def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
        
    parser = argparse.ArgumentParser(description="policy-lint CLI")
    subparsers = parser.add_subparsers(dest="subcommand")
    
    # We make subcommand required, but Python < 3.7 doesn't support required=True in add_subparsers
    # For compatibility, we can check it manually later or use standard logic.
    
    classify_parser = subparsers.add_parser("classify")
    classify_parser.add_argument("--policy", required=True, help="Path to policy JSON")
    classify_parser.add_argument("--json", action="store_true", help="Output in JSON format")
    classify_parser.add_argument("cmd_str", nargs="?", default=None, help="Command string to classify")
    
    check_parser = subparsers.add_parser("check")
    check_parser.add_argument("--policy", required=True, help="Path to policy JSON")
    check_parser.add_argument("--json", action="store_true", help="Output in JSON format")
    check_parser.add_argument("--commands", required=True, help="Path to commands file")
    
    # Handle help or no subcommands gracefully
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        sys.exit(e.code)
        
    if not args.subcommand:
        parser.print_help()
        sys.exit(0)
        
    # Determine if we should print JSON for policy loading errors
    use_json = getattr(args, "json", False)
    
    # 1. Load and validate policy
    try:
        policy = load_and_validate_policy(args.policy)
    except InvalidPolicyError as e:
        print_error("policy.invalid", str(e), use_json)
        sys.exit(2)
    except Exception as e:
        print_error("policy.invalid", f"Unexpected policy error: {e}", use_json)
        sys.exit(2)
        
    classifier = Classifier(policy)
    
    if args.subcommand == "classify":
        if args.cmd_str is None or args.cmd_str.strip() == "":
            print_error("command.input_error", "Empty command string provided", use_json)
            sys.exit(2)
            
        result = classifier.classify(args.cmd_str)
        print_classification_result(result, use_json)
        sys.exit(exit_code_for_classification(result.classification))
        
    elif args.subcommand == "check":
        if not os.path.exists(args.commands):
            print_error("command.input_error", f"Commands file not found: {args.commands}", use_json)
            sys.exit(2)
            
        try:
            with open(args.commands, 'r', encoding='utf-8') as f:
                lines = f.readlines()
        except Exception as e:
            print_error("command.input_error", f"Failed to read commands file: {e}", use_json)
            sys.exit(2)
            
        results = []
        max_exit_code = 0
        # Severity order mapping: 3 (reject/forbidden) > 1 (owner_gated) > 0 (allow)
        severity_map = {0: 0, 1: 1, 3: 2}
        
        for line in lines:
            cmd = line.strip()
            # Ignore empty lines and lines starting with #
            if not cmd or cmd.startswith("#"):
                continue
                
            result = classifier.classify(cmd)
            results.append(result)
            
            code = exit_code_for_classification(result.classification)
            if severity_map.get(code, 0) > severity_map.get(max_exit_code, 0):
                max_exit_code = code
                
        if use_json:
            import json
            out_list = []
            for r in results:
                ok = (r.decision == "allow")
                out_list.append({
                    "ok": ok,
                    "classification": r.classification,
                    "decision": r.decision,
                    "code": r.code,
                    "matched_rule": r.matched_rule,
                    "normalized_command": r.normalized_command
                })
            print(json.dumps(out_list, indent=2, ensure_ascii=False))
        else:
            for idx, r in enumerate(results):
                if idx > 0:
                    print()
                print_classification_result(r, use_json=False)
                
        sys.exit(max_exit_code)

if __name__ == "__main__":
    main()
