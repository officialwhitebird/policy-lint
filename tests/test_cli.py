import os
import json
import pytest
from policy_lint.cli import main

@pytest.fixture
def policy_path():
    return os.path.join(os.path.dirname(__file__), "fixtures", "policy_basic.json")

def test_cli_help(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["-h"])
    assert excinfo.value.code == 0
    captured = capsys.readouterr()
    assert "policy-lint" in captured.out or "policy-lint" in captured.err

def test_cli_classify_allow(policy_path, capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["classify", "--policy", policy_path, "git status --short"])
    assert excinfo.value.code == 0
    captured = capsys.readouterr()
    assert "AUTO_RUNNABLE command.allow" in captured.out
    assert "exit code: 0" in captured.out

def test_cli_classify_owner_gated_json(policy_path, capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["classify", "--policy", policy_path, "--json", "pip install requests"])
    assert excinfo.value.code == 1
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["ok"] is False
    assert data["classification"] == "owner_gated"
    assert data["code"] == "command.owner_gated"

def test_cli_classify_forbidden(policy_path, capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["classify", "--policy", policy_path, "sudo apt install curl"])
    assert excinfo.value.code == 3
    captured = capsys.readouterr()
    assert "FORBIDDEN command.forbidden" in captured.out
    assert "exit code: 3" in captured.out

def test_cli_invalid_policy(tmp_path, capsys):
    bad_policy = tmp_path / "bad.json"
    with open(bad_policy, "w", encoding="utf-8") as f:
        f.write("{invalid}")
        
    with pytest.raises(SystemExit) as excinfo:
        main(["classify", "--policy", str(bad_policy), "git status"])
    assert excinfo.value.code == 2
    captured = capsys.readouterr()
    assert "ERROR policy.invalid" in captured.out

def test_cli_missing_command(policy_path, capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["classify", "--policy", policy_path, ""])
    assert excinfo.value.code == 2
    captured = capsys.readouterr()
    assert "ERROR command.input_error" in captured.out

def test_check_batch_highest_severity(policy_path, tmp_path, capsys):
    # Prepare batch file with multiple commands
    # 1. auto_runnable (exit 0)
    # 2. owner_gated (exit 1)
    # 3. forbidden (exit 3)
    # Highest should be 3
    cmd_file = tmp_path / "commands.txt"
    with open(cmd_file, "w", encoding="utf-8") as f:
        f.write("git status --short\n")
        f.write("pip install requests\n")
        f.write("sudo apt-get update\n")
        f.write("# comment line\n")
        f.write("\n")
        
    with pytest.raises(SystemExit) as excinfo:
        main(["check", "--policy", policy_path, "--commands", str(cmd_file)])
    assert excinfo.value.code == 3
    captured = capsys.readouterr()
    # Should have output blocks for all 3 commands
    assert "AUTO_RUNNABLE" in captured.out
    assert "OWNER_GATED" in captured.out
    assert "FORBIDDEN" in captured.out

def test_check_batch_owner_gated_highest(policy_path, tmp_path, capsys):
    # 1. auto_runnable (exit 0)
    # 2. owner_gated (exit 1)
    # Highest should be 1
    cmd_file = tmp_path / "commands.txt"
    with open(cmd_file, "w", encoding="utf-8") as f:
        f.write("git status --short\n")
        f.write("pip install requests\n")
        
    with pytest.raises(SystemExit) as excinfo:
        main(["check", "--policy", policy_path, "--commands", str(cmd_file)])
    assert excinfo.value.code == 1
