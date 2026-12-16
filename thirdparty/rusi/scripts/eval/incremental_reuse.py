#!/usr/bin/env python3
import json, os, re, shutil, subprocess, sys, time
from pathlib import Path
REPO_ROOT=Path(__file__).resolve().parents[4]
SCRATCH=Path(os.environ.get('RUSI_EVAL_SCRATCH', REPO_ROOT / '.eval-scratch'))
PROJECTS_ROOT=Path(os.environ.get('RUSI_INCREMENTAL_PROJECTS', SCRATCH / 'rusi-scratch' / 'corpus-cache'))
bin=Path(sys.argv[1]); label=sys.argv[2]
extra_env={}
if len(sys.argv)>3 and sys.argv[3]:
    k,v=sys.argv[3].split('=',1); extra_env[k]=v
projects={'axum':PROJECTS_ROOT/'axum','mini-redis':PROJECTS_ROOT/'mini-redis'}
def find_edit(project_dir):
    # find first file under axum/src or src with pub fn and a simple signature
    cands=sorted(project_dir.rglob('*.rs'))
    for path in cands:
        if '/target/' in str(path) or '/.git/' in str(path): continue
        if '/src/' not in str(path): continue
        try: text=path.read_text()
        except: continue
        for m in re.finditer(r'(?m)^([ \t]*)(pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([a-z_][a-z0-9_]*)\s*\(([^)]*)\)', text):
            # skip trait generics complexity by requiring line contains fn and body brace soon
            start=m.end()
            brace=text.find('{', start)
            if brace!=-1 and brace-start < 120 and '\n' not in text[start:brace]:
                return path, m, text
    raise RuntimeError('no edit target')
def run(project_dir, cache_dir):
    st=SCRATCH/'inc-stats.json'
    env=dict(os.environ); env['RUSI_CACHE_DIR']=str(cache_dir); env.update(extra_env)
    t=time.perf_counter()
    p=subprocess.run([str(bin),'analyze','--dir',str(project_dir),'--deps','--dataflow','security-deps','--out',str(SCRATCH/'inc-out.json'),'--stats-json',str(st)],env=env,capture_output=True,text=True)
    el=time.perf_counter()-t
    if p.returncode!=0:
        print(p.stderr[-500:]); raise SystemExit(1)
    d=json.loads(st.read_text())
    return el, d
results={}
for name, src in projects.items():
    work=SCRATCH/'rusi-scratch'/'inc-projects'/name
    if work.exists(): shutil.rmtree(work)
    shutil.copytree(src, work, symlinks=True)
    cache=SCRATCH/'rusi-scratch'/'inc-cache'/f'{label}-{name}'
    if cache.exists(): shutil.rmtree(cache)
    cache.mkdir(parents=True)
    res={}
    # cold
    el,d=run(work,cache); res['cold']=el
    # no change
    el,d=run(work,cache); res['no_change']=el
    path,m,text=find_edit(work)
    # body edit: insert statement after brace
    brace=text.find('{', m.end())
    body_text=text[:brace+1]+"\n        let _rusi_incremental_probe = 0usize;"+text[brace+1:]
    path.write_text(body_text)
    el,d=run(work,cache); res['body_edit']=el
    # signature edit: restore then add param
    sig_original=m.group(0)
    params=m.group(4)
    new_params=(params+', _rusi_extra: usize') if params.strip() else '_rusi_extra: usize'
    sig_new=sig_original[:sig_original.rfind('(')]+'('+new_params+')'
    sig_text=text[:m.start()]+sig_new+text[m.end():]
    path.write_text(sig_text)
    el,d=run(work,cache); res['signature_edit']=el
    path.write_text(text)
    results[name]=res
    print(name, {k:round(v,3) for k,v in res.items()}, 'edited', path.relative_to(work))
(SCRATCH/f'inc-{label}.json').write_text(json.dumps(results,indent=2))
