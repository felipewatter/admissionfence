"""Verify distribution identity and contents; generate release checksums."""
from email.parser import BytesParser
import hashlib
from pathlib import Path
import sys
import tarfile
import tomllib
import zipfile
ROOT=Path(__file__).resolve().parents[1]

def main():
    if len(sys.argv)!=2: raise SystemExit('usage: check_release.py DIST')
    folder=Path(sys.argv[1]);version=tomllib.loads((ROOT/'pyproject.toml').read_text())['project']['version']
    wheel=folder/f'admissionfence-{version}-py3-none-any.whl';sdist=folder/f'admissionfence-{version}.tar.gz'
    if set(folder.glob('*.whl'))!={wheel} or set(folder.glob('*.tar.gz'))!={sdist}: raise SystemExit('unexpected distributions')
    with zipfile.ZipFile(wheel) as z:
        if z.testzip() is not None: raise SystemExit('wheel CRC failed')
        names=set(z.namelist());meta=[n for n in names if n.endswith('.dist-info/METADATA')]
        if len(meta)!=1: raise SystemExit('metadata invalid')
        m=BytesParser().parsebytes(z.read(meta[0]));
        if m['Version']!=version or m['Name']!='admissionfence' or m.get_all('Requires-Dist'): raise SystemExit('identity/dependencies mismatch')
        if not {f'admissionfence/{n}.py' for n in ('__init__','__main__','cli','model','engine')}<=names: raise SystemExit('wheel source missing')
    with tarfile.open(sdist,'r:gz') as t:
        prefix=f'admissionfence-{version}/';files={m.name.removeprefix(prefix) for m in t.getmembers() if m.isfile() and m.name.startswith(prefix)}
        if not {'README.md','README.en.md','LICENSE','pyproject.toml','tests/test_admissionfence.py','examples/policy.json','docs/THREAT_MODEL.md','src/admissionfence/engine.py'}<=files:raise SystemExit('source distribution incomplete')
    (folder/'SHA256SUMS').write_text(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n' for p in sorted((wheel,sdist))),encoding='utf-8',newline='\n')
    print('Distribution identity, contents and SHA-256 validated.')
if __name__=='__main__':main()
