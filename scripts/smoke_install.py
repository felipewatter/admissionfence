"""Install built wheel into an isolated virtual environment and exercise CLI."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import venv
ROOT=Path(__file__).resolve().parents[1]

def main():
    if len(sys.argv)!=2:raise SystemExit('usage: smoke_install.py WHEEL_DIRECTORY')
    wheels=list(Path(sys.argv[1]).resolve().glob('admissionfence-*.whl'))
    if len(wheels)!=1:raise SystemExit('exactly one wheel required')
    env=dict(os.environ);env.pop('PYTHONPATH',None)
    with tempfile.TemporaryDirectory() as d:
        base=Path(d);target=base/'venv';venv.EnvBuilder(with_pip=True).create(target)
        exe=target/('Scripts/python.exe' if os.name=='nt' else 'bin/python')
        subprocess.run([str(exe),'-m','pip','install','--no-index','--no-deps',str(wheels[0])],cwd=base,env=env,check=True,timeout=120)
        def run(args,expected):
            p=subprocess.run([str(exe),'-I','-m','admissionfence',*args],cwd=base,env=env,capture_output=True,text=True,timeout=30)
            if p.returncode!=expected:raise SystemExit(f'unexpected exit: {p.returncode}')
            return p.stdout
        version=run(['--version'],0).strip().split()[-1]
        if not wheels[0].name.startswith(f'admissionfence-{version}-'):raise SystemExit('version mismatch')
        args=['--policy',str(ROOT/'examples/policy.json'),'--format','json']
        b=str(ROOT/'examples/baseline.json');c=str(ROOT/'examples/candidate.json')
        if json.loads(run(['audit',*args,'--snapshot',b],0))['finding_count']!=0:raise SystemExit('baseline failed')
        if json.loads(run(['compare',*args,'--baseline',b,'--snapshot',c],1))['finding_count']!=25:raise SystemExit('candidate failed')
        run(['audit','--policy','missing.json','--snapshot',c],2)
        command=target/('Scripts/admissionfence.exe' if os.name=='nt' else 'bin/admissionfence')
        p=subprocess.run([str(command),'--version'],cwd=base,env=env,capture_output=True,text=True,check=True,timeout=30)
        if p.stdout.strip()!=f'AdmissionFence {version}':raise SystemExit('entry point failed')
    print('Installed wheel smoke passed: version, baseline, regression, invalid input, entry point.')
if __name__=='__main__':main()
