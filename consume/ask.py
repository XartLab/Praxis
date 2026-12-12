import sys,json,importlib.util,pathlib
mod=importlib.util.spec_from_file_location('assess',pathlib.Path(__file__).with_name('assess.py'))
a=importlib.util.module_from_spec(mod)
mod.loader.exec_module(a)
d=json.load(sys.stdin.buffer)['Predictions.v1']
models=d['models']
if d['unit']!='ms' or d['synthetic'] is not True or len(models)<2:raise ValueError('bad matrix')
keys=set(next(iter(models.values())))
if any(set(v)!=keys or any(type(y)!=bool for y in v.values()) for v in models.values()):raise ValueError('missing vote')
def tree(history):
    r=a.assess(models,history,keys)
    if r['state']!='distinguishable':return dict(state=r['state'],possible=r['remaining'],depth=0)
    options=[]
    for k in r['useful_probes']:
        yes,no=[tree(history+[(k,b)]) for b in (True,False)]
        options.append(dict(question=k,yes=yes,no=no,depth=1+max(yes['depth'],no['depth'])))
    return min(options,key=lambda t:t['depth'])
print(json.dumps(dict(tree=tree([]),synthetic=True,unit='ms')))
