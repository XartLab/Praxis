"""Run from any directory with Python 3.10+ and Node 24."""
from pathlib import Path
import tempfile,subprocess,shutil,sys,json,os
from kernel import load,encode
ROOT=Path(__file__).resolve().parent
def run(path,*args,expected=0,offline=False):
    env=os.environ.copy()
    if offline:env['PATH']=''
    p=subprocess.run([sys.executable,'-I','kernel.py','store',*args],env=env,cwd=path,capture_output=True)
    if p.returncode!=expected:raise RuntimeError(p.stderr.decode()+p.stdout.decode())
    return json.loads(p.stdout)
def obj(path,i):
    r=load(path/'store'/(i+'.json'))
    if i!=r['id']:raise ValueError('wrong id')
    return r
def require(ok):
    if not ok:raise ValueError('experiment failed')
def demo(out):
    out.mkdir(parents=True,exist_ok=True)
    scope='Grasp323'
    seed=['--scope',scope,'--seed','Replay323.v1','inputs/replay.json']
    full=run(ROOT,'--use','consume','--use','produce',*seed,'--require','Questions.v1')['objects']
    nodes={}
    for k,i in full.items():
        r=obj(ROOT,i)
        nodes[k]=dict(id=i,parents=r['parents'],tool=r['source']['tool'] if isinstance(r['source'],dict) else None)
    withdrawn=sorted(p.name for p in (ROOT/'produce').iterdir() if p.is_file())
    request=dict(without=withdrawn,rebuild='Questions.v1')
    for name,val in [('trace',dict(nodes=nodes)),('withdrawal',request)]:
        (out/(name+'.json')).write_bytes(encode(val))
    audit=run(ROOT,'--scope',scope,'--use','inspect','--seed','Trace.v1',str(out/'trace.json'),
              '--seed','Withdrawal.v1',str(out/'withdrawal.json'),'--require','Handoff.v1')
    plan=obj(ROOT,audit['objects']['Handoff.v1'])['value']
    target=plan['rebuild']
    transfer=plan['transfer']
    require(target not in transfer and bool(transfer))
    print('1. discovered:', ' + '.join(full))
    print('2. computed handoff:',list(transfer))
    with tempfile.TemporaryDirectory() as tmp:
        dst=Path(tmp)
        shutil.copy(ROOT/'kernel.py',dst)
        shutil.copytree(ROOT/'consume',dst/'consume',ignore=shutil.ignore_patterns('__pycache__'))
        require(not any(dst.glob('**/*.mjs')) and not (dst/'inputs').exists())
        base=['--use','consume','--scope',scope,'--require',target]
        def take(exclude=None):
            return [z for k in transfer if k!=exclude for z in ('--take',k+'.json')]
        for k,i in transfer.items():
            for dest in (dst,out):
                shutil.copy(ROOT/'store'/(i+'.json'),dest/(k+'.json'))
        for k in transfer:
            missing=run(dst,*base,*take(k),expected=2,offline=True)
            require(target in missing['blocked'])
            print('3. omitted',k,'=> blocked',missing['blocked'])
        rebuilt=run(dst,*base,*take(),offline=True)['objects'][target]
        r=obj(dst,rebuilt)
        require(full[target]==rebuilt)
        print('4. independent rebuild:',rebuilt)
        (out/'rebuilt.json').write_bytes(encode(r))
        # Change a value in the transferred object without changing its identifier.
        f=dst/(next(iter(transfer))+'.json')
        bad=load(f);bad['value']['synthetic']=False
        f.write_bytes(encode(bad))
        try:load(f)
        except ValueError as e:require(str(e)=='digest mismatch')
        else:raise ValueError('tamper accepted')
    table=obj(ROOT,full['Predictions.v1'])['value']['models']
    tree=r['value']['tree']
    for policy,votes in table.items():
        q=tree
        while 'question' in q:q=q['yes' if votes[q['question']] else 'no']
        require(q['possible']==[policy])
    require(tree['depth']==2)
    print('5. four paths verified; maximum depth',tree['depth'])
    report=dict(computed=plan,original=full[target],rebuilt=rebuilt,omission_blocked=list(transfer),
                tamper_detected=True,depth=tree['depth'],policies=list(table))
    (out/'report.json').write_text(json.dumps(report,indent=2),encoding='utf8')
if __name__=='__main__':demo(ROOT/'proof')
