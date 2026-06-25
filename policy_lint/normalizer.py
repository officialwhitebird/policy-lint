import re
import shlex

def normalize_command(command: str, case_sensitive: bool, collapse_whitespace: bool, canonicalize_pip: bool) -> str:
    cmd = command.strip()
    
    if not case_sensitive:
        cmd = cmd.lower()
        
    if canonicalize_pip:
        # Match pattern for various python command forms calling pip
        # e.g., python -m pip, py -m pip, python.exe -m pip, C:\Python39\python.exe -m pip, /usr/bin/python3 -m pip
        # Note: We match until the end of 'pip' token
        pattern = r'^(?:[a-zA-Z]:)?[^ \t\n\r\f\v]*[/\\]?py(?:thon)?(?:[0-9\.]+)?(?:\.exe)?\s+-m\s+pip(?:\b|$)'
        cmd = re.sub(pattern, 'pip', cmd, flags=re.IGNORECASE)
        
    if collapse_whitespace:
        try:
            # Split with posix=False to preserve backslashes in Windows paths
            tokens = shlex.split(cmd, posix=False)
            cmd = ' '.join(tokens)
        except Exception:
            cmd = re.sub(r'\s+', ' ', cmd)
            
    return cmd

def tokenize_command(command: str) -> list[str]:
    try:
        return shlex.split(command, posix=False)
    except Exception:
        return command.split()
