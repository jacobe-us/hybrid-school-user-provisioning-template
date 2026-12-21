"""Run from the repo root before pushing. Never echo matching values."""
import re
import subprocess
import sys
from pathlib import Path

blocked = {'.pfx', '.p12', '.pem', '.key', '.mobileconfig', '.unf', '.vpptoken',
           '.p7m', '.ovpn', '.dat', '.zip', '.bak', '.log', '.csv'}
patterns = {
    'private key': rb'-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----',
    'token': rb'\b(?:gh[pousr]_[a-zA-Z0-9]{30,}|github_pat_[\w]{30,}|AKIA[A-Z0-9]{16})\b',
    'credential literal': rb'''(?i)\b(?:password|passphrase|client_secret|api_key|psk)\s*["']?\s*[:=]\s*["'](?!REPLACE_WITH_[A-Z_]+["'])[^$<{\s"'][^"'\r\n]{7,}["']''',
    'GPP password': rb'''(?i)\bcpassword\s*=\s*["'][^"']+["']''',
    'email address': rb'(?i)[\w.+-]+@(?!(?:[\w-]+\.)*(?:example\.(?:org|com|net)|example|test|invalid)\b(?!\.))[\w.-]+\.[a-z]{2,}\b',
    'literal secure string': rb'''(?i)\bConvertTo-SecureString\s+(?:-String\s+)?["'](?!REPLACE_WITH_[A-Z_]+["'])[^$<{"'\r\n]+["']''',
    'unquoted Wi-Fi key': rb'(?i)\b(?:psk|passphrase|wifi[_ -]?key)\s*[:=]\s*[a-z0-9][^\s]{7,}',
}

def findings(name, data):
    p = Path(name)
    if (p.name.lower() in {'backup.xml', 'allgpos.xml','allgpos.html','bkupinfo.xml','gpreport.xml','gpreport.html'}
            or (p.suffix.lower() in {'.html','.htm'} and p.as_posix() != 'index.html')
            or p.suffix.lower() in blocked or p.name.lower().startswith('.env')
            or p.name.lower() in {'oauth2.txt', 'oauth2service.json', 'client_secrets.json', 'holdprinttemplate.xml'}
            or any(part.lower() in {'private','journals','exports','backup'} for part in p.parts)):
        yield 'restricted file'
    for number, line in enumerate(data.splitlines(), 1):
        for kind, pattern in patterns.items():
            if re.search(pattern, line):
                yield f'line {number} ({kind})'

def check():
    assert list(findings('test.txt', b'ghp_' + b'x'*36))
    assert list(findings('Export.csv', b''))
    assert list(findings('cfg', b'password = "' + b'x'*12 + b'"'))
    assert not list(findings('example.md', b'user@example.org'))
    for sample in (b'psk: ' + b'x'*12, b'user@' + b'school.edu', b'ConvertTo-' + b'SecureString ' + b'"fiction"'):
        assert list(findings('doc.md', sample))
    for path in ('guid/Backup.xml', 'reports/policy.html'):
        assert list(findings(path, b''))
    assert not list(findings('example.md', b'api_key: "REPLACE_WITH_KEY"'))
    failed = False
    files = subprocess.check_output(['git','ls-files','-z']).split(b'\0')
    for raw in filter(None, files):
        path = Path(raw.decode('utf-8'))
        if path.is_symlink() or not path.is_file():
            print(f'Review tracked file type: {path}')
            failed = True
            continue
        for reason in findings(path, path.read_bytes()):
            print(f'{path}: {reason}')
            failed = True
    print(f'Checked {len(files)-1} tracked paths.')
    return int(failed)

if __name__ == '__main__':
    sys.exit(check())
