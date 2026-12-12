"""Small graph. Recover the boundary between absent and retained producers."""
import sys,json
data=json.load(sys.stdin.buffer)
graph=data['Trace.v1']['nodes']
request=data['Withdrawal.v1']
gone=set(request['without'])
keep={}
seen=set()
def visit(k):
    if k in seen:return
    seen.add(k)
    r=graph[k]
    if r['tool'] in gone or r['tool'] is None:
        keep[k]=r['id']
    else:
        for p,i in r['parents'].items():
            if graph[p]['id']!=i:raise ValueError('broken edge')
            visit(p)
goal=request['rebuild']
if graph[goal]['tool'] in gone or not graph[goal]['tool']:raise ValueError('cannot rebuild goal')
visit(goal)
print(json.dumps(dict(rebuild=goal,transfer=keep)))
