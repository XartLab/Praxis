"""Finite deterministic hypotheses. No network, no writes to the observed system."""
import json, sys

def assess(models, observations, available):
    if not models or any(not isinstance(m, dict) for m in models.values()):
        raise ValueError("expected nonempty map of models")
    probes = set(available) | {k for k,v in observations}
    if any(not probes <= set(m) for m in models.values()):
        raise ValueError("missing prediction")
    live = {name:m for name,m in models.items()
            if all(m[k] == v for k,v in observations)}
    splits = {k:sorted({m[k] for m in live.values()}) for k in sorted(available)}
    splits = {k:v for k,v in splits.items() if len(v)>1}
    state = ('conflict' if not live else 'one_remaining' if len(live)==1
             else 'distinguishable' if splits else 'underdetermined')
    return dict(state=state, remaining=list(live), useful_probes=splits)

if __name__ == '__main__':
    with open(sys.argv[1], encoding='utf8') as f:
        case = json.load(f)
    history=[]
    for event in case['events']:
        if 'observe' in event:
            history.append(event['observe'])
        result=assess(case['models'],history,event['available'])
        print(json.dumps(dict(event=event,result=result),ensure_ascii=False))
