"""Validate retained origin state without opening a live workstation from the indexer."""
import hashlib,json

def validate_basket(first,second,events,inventory,retained,selected,delivered,register_digest):
    def require(ok,why):
        if not ok:
            raise ValueError(why)
    def digest(value):
        return hashlib.sha256(json.dumps(value,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
    order=first['input']['order']
    require(second['input']['order']==order and second['cart']==first['cart'],'changed basket identity')
    require(first['cart']['data']['order']==order,'wrong origin cart')
    entries=[e for e in events if (e['host'],e['app'],e['program'])==('n216','basket','cart.mjs')]
    require(len(entries)==1,'missing or ambiguous basket origin')
    event=entries[0]
    require(event['output']==first['cart'] and event['installed']==inventory,'basket origin differs')
    require(event['current']==digest({order:first['cart']})==register_digest,'cart register differs')
    require(retained==inventory,'retained basket differs')
    require('basket' not in selected.get('n216',[]) and not any(k=='n216/basket' or k.startswith('n216/basket/') for k in delivered),'basket was re-sampled')
