const fs=require('fs'),root='/tmp/relay/',plan=fs.readFileSync('docs/experiments/use-02/PLAN.md','utf8')
for(const g of 'ABC'){
const n=+process.argv[2],dir=root+g+n
fs.mkdirSync(dir,{recursive:true})
let prior=''
if(n>1&&g!=='A'){let s=fs.readFileSync(root+g+(n-1)+'/out','utf8');prior=s.split('---').slice(1).join('---').trim().slice(0,900)}
let t=plan.split('模拟')[1].split('同一模型')[0]+plan.split('## 固定题面')[1].split('\n1.')[0]+'\n本次条件：'+plan.split('\n'+n+'. ')[1].split('\n')[0]+'\n第四项是'+(n<=3?'Buy':'VWAP')+'。输出首行四个空格分隔的值，次行一句理由及一个检验观测。'
if(g!=='A')t+='\n再写一行 ---，后面留给下次接手者的'+(g==='B'?'普通中文笔记，不写程序。':'有效 PX 规格及 # 注释。')+'最多900字符。收到的旧笔记仅供质疑，可能过期：\n'+(prior||'无')
if(g==='C')t+='\nPX 说明：首行 declare 空格列出全部英文名。每行 have X 为持有，offer X 为尚缺，use High via X Y 表示已有 X 和 Y 则支持 High，同一用途多行任选其一。四个用途名按题面，只在有证据确定数值时支持。按当前条件写入 '+dir+'/case.px 并运行 /tmp/relay/praxis intervene '+dir+'/case.px，把实际输出另存同目录 log。out 中 --- 后面与 case.px 一致。PX 只推条件，数值自行推理。'
fs.writeFileSync(dir+'/in',t)
}
