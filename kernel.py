"""One scope, one value per type. Only run trusted local adapters."""
import argparse, hashlib, json, re, subprocess, sys
from pathlib import Path

def encode(x):
    return json.dumps(x,ensure_ascii=False,sort_keys=True,allow_nan=False,separators=(',',':')).encode()

def digest(x):
    return hashlib.sha256(encode(x)).hexdigest()

def package(kind,scope,value,source,parents):
    if not isinstance(value,dict) or not value: raise ValueError('expected nonempty JSON object')
    body=dict(kind=kind,scope=scope,value=value,source=source,parents=parents)
    return dict(body,id=digest(body))

def put(store,record):
    store.mkdir(parents=True,exist_ok=True)
    path=store/(record['id']+'.json')
    content=encode(record)
    if path.exists():
        if path.read_bytes()!=content: raise ValueError('corrupt object')
    else:
        with path.open('xb') as f: f.write(content)
    return path

def load(path):
    r=json.loads(path.read_bytes())
    if r!=package(**{k:v for k,v in r.items() if k!='id'}):raise ValueError('digest mismatch')
    return r

def rules(dirs):
    out={}
    for folder in dirs:
        for file in sorted(folder.glob('*.px')):
            for line in file.read_text(encoding='utf8').splitlines():
                line=line.split('#')[0].strip()
                if not line: continue
                m=re.fullmatch(r'([\w.]+) <- ([\w.]+(?: [\w.]+)*) by ([\w-]+\.(?:py|mjs))',line)
                if not m: raise ValueError(line)
                kind,needs,tool=m.groups()
                if kind in out: raise ValueError('ambiguous producer '+kind)
                out[kind]=(needs.split(),folder/tool)
    return out

def discover(initial,ops):
    known=set(initial)
    order=[]
    while True:
        ready=sorted(k for k,(needs,_) in ops.items() if k not in known and set(needs)<=known)
        if not ready:return order
        order.extend(ready)
        known.update(ready)

def execute(store,inputs,ops):
    if len({x["scope"] for x in inputs})>1:raise ValueError('need one common scope')
    known={x['kind']:x for x in inputs}
    if len(known)!=len(inputs): raise ValueError('duplicate input')
    if set(known)&ops.keys():raise ValueError('input shadows a producer')
    for x in inputs: put(store,x)
    for kind in discover(known,ops):
        needs,tool=ops[kind]
        parents={k:known[k]['id'] for k in needs}
        cmd=[sys.executable,'-I',str(tool.resolve())] if tool.suffix=='.py' else ['node',str(tool.resolve())]
        files={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in tool.parent.iterdir()
               if p.suffix in ('.py','.mjs','.px')}
        source=dict(tool=tool.name,files=files)
        raw=subprocess.run(cmd,input=encode({k:known[k]['value'] for k in needs}),
                           stdout=subprocess.PIPE,check=True,timeout=30).stdout
        known[kind]=package(kind,inputs[0]['scope'],json.loads(raw),source,parents)
        put(store,known[kind])
    return known

def main():
    p=argparse.ArgumentParser()
    p.add_argument('store',type=Path)
    p.add_argument('--use',action='append',default=[],type=Path)
    p.add_argument('--take',action='append',default=[],type=Path)
    p.add_argument('--seed',action='append',nargs=2,default=[])
    p.add_argument('--scope')
    p.add_argument('--require',action='append',default=[])
    a=p.parse_args()
    if a.seed and not a.scope:p.error('seed needs --scope')
    ins=[load(f) for f in a.take]
    if a.scope and any(x['scope']!=a.scope for x in ins):p.error('wrong scope')
    for kind,f in a.seed:
        ins.append(package(kind,a.scope,json.loads(Path(f).read_bytes()),'external',{}))
    ops=rules(a.use)
    result=execute(a.store,ins,ops)
    blocked={k:sorted(set(v[0])-result.keys()) for k,v in ops.items() if k not in result}
    print(json.dumps(dict(objects={k:x['id'] for k,x in result.items()},blocked=blocked)))
    if set(a.require)-result.keys():sys.exit(2)

if __name__=='__main__':main()
