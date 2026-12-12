import {pool} from './policy.mjs'
import {readFileSync} from 'node:fs'
const b=JSON.parse(readFileSync(0,'utf8'))['Timing.v1'].before
console.log(JSON.stringify({synthetic:pool([b,59000,61000])}))
