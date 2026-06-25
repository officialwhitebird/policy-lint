import os
import pytest
from policy_lint.policy import load_and_validate_policy
from policy_lint.classifier import Classifier

@pytest.fixture
def classifier():
    fixture_path = os.path.join(os.path.dirname(__file__), "fixtures", "policy_basic.json")
    policy = load_and_validate_policy(fixture_path)
    return Classifier(policy)

def test_classify_pip_install_requests(classifier):
    res = classifier.classify("pip install requests")
    assert res.classification == "owner_gated"
    assert res.decision == "pause"
    assert res.code == "command.owner_gated"
    assert "remote_index_capable_pip_install" in res.matched_rule

def test_classify_pip_install_editable_allow(classifier):
    res = classifier.classify("pip install -e .")
    assert res.classification == "scoped_local"
    assert res.decision == "allow"
    assert res.code == "command.allow"
    assert "local_editable_install_no_extras" in res.matched_rule

def test_classify_pip_install_editable_gated_with_extra(classifier):
    # Has extra positional argument requests -> should fall through to owner_gated
    res = classifier.classify("pip install -e . requests")
    assert res.classification == "owner_gated"
    assert res.decision == "pause"

def test_classify_pip_install_editable_dev_gated(classifier):
    # Without offline flags -> should fall through to owner_gated
    res = classifier.classify("pip install -e .[dev]")
    assert res.classification == "owner_gated"
    assert res.decision == "pause"

def test_classify_pip_install_editable_dev_offline_allow(classifier):
    # With offline flags -> should match offline_editable_install_with_dev_extras
    res = classifier.classify("pip install --no-index --no-build-isolation -e .[dev]")
    assert res.classification == "scoped_local"
    assert res.decision == "allow"
    assert "offline_editable_install_with_dev_extras" in res.matched_rule

def test_classify_git_status(classifier):
    res = classifier.classify("git status --short")
    assert res.classification == "auto_runnable"
    assert res.decision == "allow"

def test_classify_fail_closed_default(classifier):
    res = classifier.classify("python scripts/unknown.py")
    assert res.classification == "owner_gated"
    assert res.decision == "pause"
    assert res.matched_rule == "default_unmatched"

def test_classify_forbidden_sudo(classifier):
    res = classifier.classify("sudo apt install curl")
    assert res.classification == "forbidden"
    assert res.decision == "reject"
    assert res.code == "command.forbidden"

def test_classify_forbidden_runas(classifier):
    res = classifier.classify("runas /user:administrator cmd")
    assert res.classification == "forbidden"
    assert res.decision == "reject"

def test_classify_reject_path_linux(classifier):
    res = classifier.classify("cat /home/alex/.ssh/id_rsa")
    assert res.classification == "reject"
    assert res.decision == "reject"
    assert res.code == "command.reject"

def test_classify_reject_path_windows(classifier):
    # Backslash case and %USERPROFILE% placeholder
    res = classifier.classify("type %USERPROFILE%\\.ssh\\id_rsa")
    assert res.classification == "reject"
    assert res.decision == "reject"
