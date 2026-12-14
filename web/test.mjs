// Run after node web/build.mjs. Exercises the actual embedded binary.
import {readFileSync} from 'node:fs'
import assert from 'node:assert/strict'
const html=readFileSync('target/Praxis.html','utf8')
const bytes=Buffer.from(html.match(/atob\('([A-Za-z0-9+/=]+)'\)/)[1],'base64')
const module=new WebAssembly.Module(bytes)
assert.deepEqual(WebAssembly.Module.imports(module),[])
const px=new WebAssembly.Instance(module).exports
function call(op,...parts){
 const data=Buffer.from(parts.join('\0'))
 const p=px.reserve_input(data.length)
 new Uint8Array(px.memory.buffer,p,data.length).set(data)
 const start=px.evaluate(op)
 return Buffer.from(px.memory.buffer,start,px.result_len()).toString()
}
const read=p=>readFileSync(p,'utf8').trim().replaceAll('\r\n','\n')
const spec=read('examples/handoff.px')
const [goal,n,first,proof,second,rebuild]=call(0,spec).split('\0')
assert.deepEqual([goal,n,first,second],['+Questions','2','Predictions','Generator + Timing'])
for(const term of [proof,rebuild])assert.ok(call(1,spec,term).startsWith('+'))
assert.match(call(1,spec,rebuild.split('\n').slice(1).join('\n')),/^-.*缺少/)
assert.equal(call(0,spec.replace('have Ask','')),'+Questions\x000')
assert.equal(call(0,'have A\nwant A'),'+A\x001\0\0')
assert.match(call(0,'want A\nA <- B\nB <- A'),/^\+A\x000$/)
for(const [id,input] of [['ms','22567 21689'],['s','22.567 21.689']]){
 assert.equal(call(2,spec,rebuild,read('examples/units/'+id+'.px'),input),'+'+read('proof/rust.jsonl'))
}
for(const id of ['fault','mismatch'])assert.ok(call(2,spec,rebuild,read('examples/units/'+id+'.px'),'22567 21689').startsWith('-'))
assert.match(call(0,spec.replace('offer Predictions','offer Predicitons')),/^-.*未定义名称 Predicitons/)
assert.match(call(3,read('examples/judge.px')),/观测相同，τ 变化，问题树可沿用/)
const tdx=read("examples/tdx.px")
assert.match(call(4,tdx,"-Seam"),/Volume\t需复核/)
assert.match(call(4,tdx,"-Seam +MinuteScope"),/\nVolume\t可继续/)
assert.match(call(4,tdx,"-Sea"),/未持有/)
const c5=read('examples/conflict.px')
const both='+TotalTen +TotalFourteen'
assert.match(call(4,c5,both),/Count\t依据冲突/)
assert.match(call(4,c5,both),/High\t可继续/)
assert.match(call(4,c5,both+' then -TotalTen'),/Count\t重新可用/)
assert.match(call(4,c5.replace(/^forbid .*$/m,''),both),/Count\t新增可用/)
const scope=['challenge/baseline','challenge/bounded','challenge/wider','collect/fraction'].map(x=>read('examples/'+x+'.px')).join('\n')
const table=call(5,read('examples/challenge/schema.px'),read('examples/collect/research.px'),scope)
assert.equal(table,'+'+read('examples/collect/research.table.px'))
assert.match(call(6,table.slice(1),'pages=P','volume=14','amount=150'),/count 尚不能确定\nhigh=12\n# 可采集 receipt/)
console.log('Offline WASM checks passed')
