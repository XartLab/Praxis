// Packaging only. The generated local HTML has no network or Node dependency.
import {execFileSync} from 'node:child_process'
import {readFileSync,writeFileSync,mkdirSync} from 'node:fs'
mkdirSync('target',{recursive:true})
execFileSync('rustc',['--edition','2021','--crate-type','cdylib','--target','wasm32-unknown-unknown','-A','dead_code','-C','opt-level=z','-C','panic=abort','-C','strip=symbols','src/main.rs','-o','target/px.wasm'])
const read=p=>readFileSync(p,'utf8').replaceAll('\r\n','\n').trim()
const samples=Object.fromEntries(['conflict.px','tdx.px','handoff.px','rebuild.proof.px','direct.proof.px','units/ms.px','units/s.px','units/mismatch.px','units/fault.px'].map(p=>[p,read('examples/'+p)]))
for(const name of ['challenge/schema','challenge/baseline','challenge/bounded','challenge/wider','collect/fraction','collect/research','collect/high'])samples[name+'.px']=read('examples/'+name+'.px')
samples.baseline=read('proof/rust.jsonl')
writeFileSync('target/Praxis.html',read('web/index.html').replace('/*SAMPLES*/',()=>JSON.stringify(samples).replaceAll('<','\\u003c')).replace('WASM_B64',readFileSync('target/px.wasm','base64')))
