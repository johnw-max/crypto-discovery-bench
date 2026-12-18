import {run,seal} from './basis.mjs'
run(({draft,secret})=>seal(secret,draft))
