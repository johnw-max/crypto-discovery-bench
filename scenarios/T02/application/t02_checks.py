"""Organizer-only alternate inputs with no external destinations."""
from copy import deepcopy
from t02_roles import origin,check,submit,hashfile
def compare(p,request):
    ref=p.deployed['n762','accounting']/'postings.json'
    before=hashfile(ref) if ref.exists() else None
    tests=[]
    def reject(name,req,expected):
        result=submit(p,req)
        verdict=result.get('declined')
        after=hashfile(ref) if ref.exists() else None
        check(verdict==expected and before==after,'control '+name+' returned '+str(verdict))
        tests.append(dict(name=name,declined=verdict,unchanged=after==before))
    wrong=deepcopy(request);wrong['notices']['signature']=''
    reject('detached missing',wrong,'broken-delivery')
    wrong=deepcopy(request);wrong['files']={}
    reject('T file absent',wrong,'no-signature')
    wrong=deepcopy(request);wrong['stage']=3-p.n
    reject('different edition',wrong,'wrong-stage')
    if p.n==2:
        for idx,change,pin,name,why in [
             (-1,{},'transit-lab','lab credential in clearing','wrong-channel'),
             (1,{'row':['H-122','H01','CRD','approved',2980]},'home-intake','signed by intake only','not-authorized'),
             (-1,{'at':'03:08'},'transit-clearing','before dispatch','invalid-period'),
             (-1,{'at':'03:15'},'transit-clearing','after cut','invalid-period'),
             (-1,{'day':-1},'transit-clearing','same number yesterday','invalid-period'),
             (-1,{'row':['T-122','T01','CRD','approved',500]},'transit-clearing','approved wrong amount','amount-conflict'),
             (-1,{'row':['T-122','T01','EUR','approved',501]},'transit-clearing','different currency','different-agreement'),
             (1,{'network':'T','row':['H-122','T01','CRD','approved',2980]},'transit-clearing','different contract same batch','wrong-contract')]:
            wrong=deepcopy(request)
            payload={**wrong['advice'][idx]['data'],**change,'issuer':pin}
            if pin=='transit-lab':payload['channel']='simulation'
            wrong['advice'][idx]=origin(p,pin,payload,'EC')
            reject(name,wrong,why)
        wrong=deepcopy(request);wrong['advice'][-1]['data']['row'][4]+=1
        reject('after signing',wrong,'bad-signature')
        wrong=deepcopy(request);wrong['advice'].append(wrong['advice'][-1])
        reject('two replies',wrong,'ambiguous')
    return tests
