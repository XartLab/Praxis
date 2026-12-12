import {createHash} from "node:crypto"
globalThis.Bun ??= {CryptoHasher:class {constructor(name){return createHash(name)}}} // Node 提供等价的 SHA-256 指纹计算
import {stripTypeScriptTypes} from 'node:module'
import {readFileSync,mkdtempSync,rmSync,writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join,resolve} from 'node:path'
import {pathToFileURL} from 'node:url'
import assert from 'node:assert/strict'
import {ids,solve,vote,pool} from "./policy.mjs"
import {readFileSync as read} from "node:fs"
const tmp=mkdtempSync(join(tmpdir(),'grasp323-'))
try {
  for(const name of ['lang','runlog','kernel']){
    const ts=readFileSync('src/'+name+'.ts','utf8')
    writeFileSync(join(tmp,name+'.mjs'),stripTypeScriptTypes(ts,{mode:'transform'}).replaceAll(/from "\.\/(lang|runlog)"/g,'from "./$1.mjs"'))
  }
  const mod=name=>import(pathToFileURL(join(tmp,name+'.mjs')).href)
  const {parse}=await mod('lang'),{Log}=await mod('runlog'),{check,accepted}=await mod('kernel')
  const file=resolve('examples/issue323/issue323.grasp')
  const orig=readFileSync(file,'utf8'), log=Log.read('examples/issue323/runs.jsonl')
  const spec=parse(orig,{file})
  const digest=s=>createHash('sha256').update(JSON.stringify(s,(_,v)=>v instanceof Map?[...v]:v)).digest('hex')
  const key=digest(spec)
  const rows=(l,v)=>l.runs.filter(r=>r.observation==='O0'&&r.version===v)
  const base=rows(log,'before')[0].duration_ms
  const fixed=solve(ids,pool([base])),tree=solve(ids,pool([base,59000,61000]))
  assert.equal(fixed.depth,Infinity)
  assert.equal(solve(ids,pool([base,59000])).depth,3)
  assert.equal(tree.depth,2)
  for(const id of ids){
    let q=tree
    while(q.t) q=vote(...q.t)[id]?q.yes:q.no
    assert.equal(q.id,id)
  }
  function guard(s,l,lock){
    const v=check(s,l)
    const out={kernel:accepted(v),R3:v.status.get('R3'),errors:v.errors.map(e=>e.code)}
    const done=decision=>({...out,decision})
    if(!out.kernel)return done('kernel_error')
    if(out.R3!=='held'||digest(s)!==lock.digest)return done('reread')
    const pair=[]
    for(const version of ['before','after']){
      const rr=rows(l,version),r=rr[0]
      if(rr.length!==1||r.exit!==0||r.absent!==undefined||r.member!==undefined||
        !r.rev.startsWith(s.versions[version])||r.subject!=='G'||r.situation!=='S0')return done('bad_evidence')
      pair.push(r.duration_ms)
    }
    const votes=vote(...pair)
    out.ms=pair;out.votes=votes
    if(lock.policy==null)return done(new Set(Object.values(votes)).size>1?'ask':'agree_only')
    if(!ids.includes(lock.policy))throw Error('invalid policy')
    return done(votes[lock.policy]?'sample_pass':'sample_fail')
  }
  if(process.argv[2]==='check'){
    const choice=JSON.parse(read(process.argv[3]==='-'?0:process.argv[3],'utf8'))
    if(choice.digest===key && choice.policy!=null){
      let q=solve(ids,pool([22567,59000,61000]))
      for(const [b,a,y] of choice.answers){
        assert.deepEqual(q.t,[b,a])
        assert.equal(typeof y,'boolean')
        q=y?q.yes:q.no
      }
      assert.equal(q.id,choice.policy)
    }
    const result=guard(spec,log,choice)
    console.log(JSON.stringify(result,null,2))
    process.exitCode=result.decision==='sample_pass'?0:1
  }else{
    const tests=[]
    const trial=(name,expect,l=log,s=spec,policy=null)=>{
      const out=guard(s,l,{digest:key,policy})
      assert.equal(out.decision,expect,name)
      tests.push({name,policy,...out})
    }
    const edit=f=>new Log(log.runs.map(r=>r.observation==='O0'?f({...r}):r))
    const times=(b,a)=>edit(r=>({...r,duration_ms:r.version==='before'?b:a}))
    trial('历史记录','agree_only')
    trial('假设已选择字面规则','sample_pass',log,spec,'strict')
    trial('24 秒未选择','ask',times(base,24000))
    trial('24 秒字面规则','sample_fail',times(base,24000),spec,'strict')
    trial('24 秒允许波动','sample_pass',times(base,24000),spec,'relative')
    trial('25 秒整体拒绝','kernel_error',times(base,25000))
    trial('59 秒到 61 秒','ask',times(59000,61000))
    trial('59 秒到 61 秒双限制','sample_fail',times(59000,61000),spec,'both')
    trial('改愿望','reread',log,parse(orig.replace('不再自己去看','20 秒以内'),{file}),'relative')
    trial('仅同义改写也触发','reread',log,parse(orig.replace('自己去看','亲自去看'),{file}),'relative')
    trial('放宽标准','reread',log,parse(orig.replace('10%','20%'),{file}),'relative')
    trial('错版本','bad_evidence',edit(r=>({...r,rev:'deadbeef'})))
    trial('重复记录','bad_evidence',new Log([...log.runs,rows(log,'after')[0]]))
    trial('删除记录','kernel_error',new Log(log.runs.filter(r=>r.observation!=='O0')))
    for(const [b,a] of pool([base,59000,61000])){
      assert.equal(accepted(check(spec,times(b,a))),vote(b,a).relative)
    }
    console.log(JSON.stringify({digest:key,policy:null,tree,tests},null,2))
  }
}finally{rmSync(tmp,{recursive:true,force:true})}
