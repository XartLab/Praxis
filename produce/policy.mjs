// 针对非负整数毫秒的四个假设。使用整数比较。
export function vote(b,a){
  if(![a,b].every(n=>Number.isSafeInteger(n)&&n>=0&&n<=1e12)) throw Error('invalid duration')
  return {strict:a<=b,relative:a*10<=b*11,minute:a<=60000,both:a*10<=b*11&&a<=60000}
}
export const names={strict:'不变慢',relative:'最多慢 10%',minute:'最多 60 秒',both:'同时满足 10% 和 60 秒'}
export const ids=Object.keys(names)
export function pool(baselines){
  return baselines.flatMap(b=>{
    const edges=[...new Set([b,Math.floor(b*11/10),60000])].sort((x,y)=>x-y)
    return edges.slice(1).map((hi,i)=>{
      const lo=edges[i]+1
      const a=Math.ceil(lo/1000)*1000
      return [b,a<=hi?a:lo]
    })
  })
}
// 最小化最坏情况下的提问次数。相同预测无法递归分裂。
export function solve(candidates,tests){
  if(candidates.length===1)return {depth:0,id:candidates[0]}
  let best={depth:Infinity,unresolved:candidates}
  for(const t of tests){
    const v=vote(...t),yes=candidates.filter(i=>v[i]),no=candidates.filter(i=>!v[i])
    if(!yes.length||!no.length)continue
    const y=solve(yes,tests),n=solve(no,tests),depth=1+Math.max(y.depth,n.depth)
    if(depth<best.depth)best={depth,t,yes:y,no:n}
  }
  return best
}
