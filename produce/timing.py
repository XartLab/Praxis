import json,sys
rows=[r for r in json.load(sys.stdin.buffer)['Replay323.v1']['tests'] if r['name']=='历史记录']
if len(rows)!=1:sys.exit(2)
r,=rows
if r['kernel'] is not True or r['R3']!='held' or r['errors']:raise ValueError('rejected replay')
b,a=r['ms']
if not all(type(n)==int and 0<n<=10**12 for n in (b,a)):raise ValueError('bad ms')
print(json.dumps(dict(before=b,after=a)))
