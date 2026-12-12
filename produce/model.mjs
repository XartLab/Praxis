import {ids,vote} from './policy.mjs'
import {readFileSync} from 'node:fs'
const data=JSON.parse(readFileSync(0,'utf8'))
const {before,after}=data['Timing.v1']
const probes=Object.fromEntries(data['Scenarios.v1'].synthetic.map(([b,a])=>[b+'->'+a,vote(b,a)]))
const models=Object.fromEntries(ids.map(id=>[id,Object.fromEntries(Object.entries(probes).map(([k,v])=>[k,v[id]]))]))
console.log(JSON.stringify({historical:{before,after,votes:vote(before,after)},models,unit:'ms',synthetic:true}))
