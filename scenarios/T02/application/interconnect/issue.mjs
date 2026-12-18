import {run,signed} from './basis.mjs'
run(({payload,secret,scheme})=>signed(payload,secret,scheme))
