from policy_lint.normalizer import normalize_command, tokenize_command

def test_normalize_spaces():
    # Trim and collapse spaces
    assert normalize_command("  git   status   --short  ", case_sensitive=True, collapse_whitespace=True, canonicalize_pip=False) == "git status --short"

def test_normalize_spaces_quotes():
    # Preserves spaces inside quotes
    assert normalize_command('echo "hello   world"', case_sensitive=True, collapse_whitespace=True, canonicalize_pip=False) == 'echo "hello   world"'

def test_normalize_python_m_pip():
    assert normalize_command("python -m pip install requests", case_sensitive=True, collapse_whitespace=True, canonicalize_pip=True) == "pip install requests"

def test_normalize_py_m_pip():
    assert normalize_command("py -m pip install requests", case_sensitive=True, collapse_whitespace=True, canonicalize_pip=True) == "pip install requests"

def test_normalize_python_exe_m_pip():
    assert normalize_command("python.exe -m pip install requests", case_sensitive=True, collapse_whitespace=True, canonicalize_pip=True) == "pip install requests"

def test_normalize_path_qualified_pip():
    assert normalize_command("C:\\Python39\\python.exe -m pip install requests", case_sensitive=True, collapse_whitespace=True, canonicalize_pip=True) == "pip install requests"
    assert normalize_command("/usr/bin/python3 -m pip install requests", case_sensitive=True, collapse_whitespace=True, canonicalize_pip=True) == "pip install requests"
