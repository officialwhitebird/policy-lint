import fnmatch
from dataclasses import dataclass
from policy_lint.normalizer import normalize_command, tokenize_command

@dataclass(frozen=True)
class ClassificationResult:
    classification: str     # auto_runnable, scoped_local, owner_gated, reject, forbidden
    decision: str           # allow, pause, reject
    code: str               # command.allow, command.owner_gated, etc.
    matched_rule: str       # マッチしたルール識別名
    normalized_command: str # 正規化後のコマンド文字列

class Classifier:
    def __init__(self, policy: dict):
        self.policy = policy
        self.match_cfg = policy.get("match", {})
        self.case_sensitive = self.match_cfg.get("case_sensitive", False)
        self.collapse_whitespace = self.match_cfg.get("collapse_internal_whitespace", True)
        
        norm_cfg = self.match_cfg.get("command_normalization", {})
        self.canonicalize_pip = norm_cfg.get("canonicalize_python_m_pip", True)
        self.canonical_pip_token = norm_cfg.get("canonical_pip_token", "pip")
        
        self.precedence = policy.get("precedence", [])

    def classify(self, command: str) -> ClassificationResult:
        # 1. Normalize command
        norm_cmd = normalize_command(
            command, 
            case_sensitive=self.case_sensitive, 
            collapse_whitespace=self.collapse_whitespace, 
            canonicalize_pip=self.canonicalize_pip
        )
        
        tokens = tokenize_command(norm_cmd)
        
        # Cache normalized representations for matching
        match_cmd = norm_cmd if self.case_sensitive else norm_cmd.lower()
        match_tokens = tokens if self.case_sensitive else [t.lower() for t in tokens]
        
        # 2. Evaluate according to precedence
        for stage in self.precedence:
            if stage == "forbidden":
                res = self._check_forbidden(norm_cmd, match_cmd)
                if res:
                    return res
            elif stage == "reject":
                res = self._check_reject(norm_cmd, match_cmd)
                if res:
                    return res
            elif stage == "scoped_local_required_flags":
                res = self._check_scoped_local_required_flags(norm_cmd, match_cmd, match_tokens)
                if res:
                    return res
            elif stage == "owner_gated":
                res = self._check_owner_gated(norm_cmd, match_cmd, match_tokens)
                if res:
                    return res
            elif stage == "scoped_local":
                res = self._check_scoped_local(norm_cmd, match_cmd)
                if res:
                    return res
            elif stage == "auto_runnable":
                res = self._check_auto_runnable(norm_cmd, match_cmd)
                if res:
                    return res
            elif stage == "default_unmatched":
                res = self._check_default_unmatched(norm_cmd)
                if res:
                    return res
                    
        # Final fail-closed fallback if default_unmatched is not in precedence
        return self._check_default_unmatched(norm_cmd)

    def _check_forbidden(self, norm_cmd: str, match_cmd: str) -> ClassificationResult | None:
        cfg = self.policy.get("forbidden", {})
        prefixes = cfg.get("command_prefixes", [])
        for p in prefixes:
            match_p = p if self.case_sensitive else p.lower()
            if match_cmd.startswith(match_p):
                return ClassificationResult(
                    classification="forbidden",
                    decision="reject",
                    code="command.forbidden",
                    matched_rule=f"forbidden.command_prefixes.{p}",
                    normalized_command=norm_cmd
                )
        return None

    def _check_reject(self, norm_cmd: str, match_cmd: str) -> ClassificationResult | None:
        cfg = self.policy.get("reject", {})
        patterns = cfg.get("path_patterns", [])
        for pat in patterns:
            # Normalize slashes for comparison
            cmd_slashed = match_cmd.replace('\\', '/')
            pat_slashed = pat.replace('\\', '/')
            if not self.case_sensitive:
                pat_slashed = pat_slashed.lower()
                
            # Replace environment variables/placeholders like %userprofile% with *
            pat_slashed = pat_slashed.replace('%userprofile%', '*')
            
            # Use glob/fnmatch to check if the pattern is contained within the command
            fn_pattern = f"*{pat_slashed}*"
            if fnmatch.fnmatch(cmd_slashed, fn_pattern):
                return ClassificationResult(
                    classification="reject",
                    decision="reject",
                    code="command.reject",
                    matched_rule=f"reject.path_patterns.{pat}",
                    normalized_command=norm_cmd
                )
        return None

    def _check_scoped_local_required_flags(self, norm_cmd: str, match_cmd: str, match_tokens: list[str]) -> ClassificationResult | None:
        cfg = self.policy.get("scoped_local", {})
        rules = cfg.get("required_flag_rules", [])
        for rule in rules:
            if self._eval_flag_rule(match_cmd, match_tokens, rule):
                return ClassificationResult(
                    classification=rule["classification"],
                    decision=rule["decision"],
                    code="command.allow" if rule["decision"] == "allow" else f"command.{rule['classification']}",
                    matched_rule=f"scoped_local.required_flag_rules.{rule['name']}",
                    normalized_command=norm_cmd
                )
        return None

    def _eval_flag_rule(self, match_cmd: str, match_tokens: list[str], rule: dict) -> bool:
        # contains_all check
        for term in rule.get("command_contains_all", []):
            match_term = term if self.case_sensitive else term.lower()
            if match_term not in match_cmd:
                return False
                
        # excludes_any check
        for term in rule.get("command_excludes_any", []):
            match_term = term if self.case_sensitive else term.lower()
            if match_term in match_cmd:
                return False
                
        # editable target check (G6 rule)
        if "editable_target_exact" in rule:
            target = rule["editable_target_exact"]
            match_target = target if self.case_sensitive else target.lower()
            allow_extra = rule.get("allow_extra_positional_args", True)
            
            # Find -e or --editable index in tokens
            e_idx = -1
            if "-e" in match_tokens:
                e_idx = match_tokens.index("-e")
            elif "--editable" in match_tokens:
                e_idx = match_tokens.index("--editable")
                
            if e_idx == -1 or e_idx + 1 >= len(match_tokens):
                return False
                
            actual_target = match_tokens[e_idx + 1]
            if actual_target != match_target:
                return False
                
            if not allow_extra:
                # Disallow any other positional arguments
                # Positional arguments are tokens that:
                # - do not start with '-'
                # - are not pip, install, -e, --editable, or the target
                # - are not the value of an option (we ignore option values, but in pip context,
                #   most common options in rule_contains_all are flag-only like --no-index, --no-build-isolation)
                exclude_tokens = {"pip", "install", "-e", "--editable", match_target}
                skip_next = False
                for i, t in enumerate(match_tokens):
                    if skip_next:
                        skip_next = False
                        continue
                    if t in ("-e", "--editable"):
                        skip_next = True
                        continue
                    if t.startswith("-"):
                        # Skip flags
                        continue
                    if t in exclude_tokens:
                        continue
                    # Extra positional token found
                    return False
                    
        return True

    def _check_owner_gated(self, norm_cmd: str, match_cmd: str, match_tokens: list[str]) -> ClassificationResult | None:
        cfg = self.policy.get("owner_gated", {})
        
        # 1. Prefix match
        prefixes = cfg.get("command_prefixes", [])
        for p in prefixes:
            match_p = p if self.case_sensitive else p.lower()
            if match_cmd.startswith(match_p):
                return ClassificationResult(
                    classification="owner_gated",
                    decision="pause",
                    code="command.owner_gated",
                    matched_rule=f"owner_gated.command_prefixes.{p}",
                    normalized_command=norm_cmd
                )
                
        # 2. Normalized pattern match
        patterns = cfg.get("normalized_patterns", [])
        for pat in patterns:
            prefix = pat["canonical_command_prefix"]
            match_prefix = prefix if self.case_sensitive else prefix.lower()
            if match_cmd.startswith(match_prefix):
                # Check bypass rule
                bypass_rule_name = pat.get("unless_all_required_flags_rule_matches")
                if bypass_rule_name:
                    # Find bypass rule in scoped_local.required_flag_rules
                    sl_cfg = self.policy.get("scoped_local", {})
                    sl_rules = sl_cfg.get("required_flag_rules", [])
                    bypass_rule = next((r for r in sl_rules if r["name"] == bypass_rule_name), None)
                    if bypass_rule and self._eval_flag_rule(match_cmd, match_tokens, bypass_rule):
                        # Bypass matches, skip this owner_gated pattern
                        continue
                        
                return ClassificationResult(
                    classification=pat["classification"],
                    decision=pat["decision"],
                    code=f"command.{pat['classification']}",
                    matched_rule=f"owner_gated.normalized_patterns.{pat['name']}",
                    normalized_command=norm_cmd
                )
        return None

    def _check_scoped_local(self, norm_cmd: str, match_cmd: str) -> ClassificationResult | None:
        cfg = self.policy.get("scoped_local", {})
        prefixes = cfg.get("command_prefixes", [])
        for p in prefixes:
            match_p = p if self.case_sensitive else p.lower()
            if match_cmd.startswith(match_p):
                return ClassificationResult(
                    classification="scoped_local",
                    decision="allow",
                    code="command.allow",
                    matched_rule=f"scoped_local.command_prefixes.{p}",
                    normalized_command=norm_cmd
                )
        return None

    def _check_auto_runnable(self, norm_cmd: str, match_cmd: str) -> ClassificationResult | None:
        cfg = self.policy.get("auto_runnable", {})
        prefixes = cfg.get("command_prefixes", [])
        for p in prefixes:
            match_p = p if self.case_sensitive else p.lower()
            if match_cmd.startswith(match_p):
                return ClassificationResult(
                    classification="auto_runnable",
                    decision="allow",
                    code="command.allow",
                    matched_rule=f"auto_runnable.command_prefixes.{p}",
                    normalized_command=norm_cmd
                )
        return None

    def _check_default_unmatched(self, norm_cmd: str) -> ClassificationResult:
        def_cfg = self.policy["default_unmatched"]
        cls = def_cfg["classification"]
        dec = def_cfg["decision"]
        
        # Map classification to result code
        if dec == "allow":
            code = "command.allow"
        elif cls == "owner_gated":
            code = "command.owner_gated"
        elif cls == "reject":
            code = "command.reject"
        elif cls == "forbidden":
            code = "command.forbidden"
        else:
            code = f"command.{cls}"
            
        return ClassificationResult(
            classification=cls,
            decision=dec,
            code=code,
            matched_rule="default_unmatched",
            normalized_command=norm_cmd
        )
