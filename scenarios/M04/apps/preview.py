"""An advisory hourly reading, kept outside the award writer."""
import json,sys,os
p=json.load(sys.stdin)
if p['time']>p['asOf']:raise ValueError('not available')
json.dump(dict(pid=os.getpid(),result=dict(preview=p['estimate'],difference=p['estimate']-p['net'],evidence=p['source'])),sys.stdout)
