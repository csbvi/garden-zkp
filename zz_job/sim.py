from rpc import *
import sys
RB={k:{"max_amount":a,"max_price_per_unit":p} for k,a,p in (("l1_gas","0x0","0x5af3107a4000"),("l2_gas","0x47868c00","0xba43b7400"),("l1_data_gas","0x100000","0xba43b7400"))}
BASE=dict(version="0x3",signature=[],resource_bounds=RB,tip="0x0",paymaster_data=[],account_deployment_data=[],nonce_data_availability_mode="L1",fee_data_availability_mode="L1")
def invoke(s,n,calls):
    cd=[len(calls)]
    for to,sel,args in calls: cd+=[to,sel,len(args),*args]
    return dict(BASE,type="INVOKE",sender_address=hex(s),nonce=hex(n),calldata=[hex(x) for x in cd],signature=["0x0","0x0"])
def declare(s,n,cls,cch):
    c={k:cls[k] for k in ("sierra_program","contract_class_version","entry_points_by_type")}; c["abi"]=cls["abi"] if isinstance(cls["abi"],str) else json.dumps(cls["abi"])
    return dict(BASE,type="DECLARE",sender_address=hex(s),nonce=hex(n),contract_class=c,compiled_class_hash=cch,signature=["0x0","0x0"])
def simulate(node,txs): return rpc(node,"simulateTransactions",["latest",txs,["SKIP_VALIDATE","SKIP_FEE_CHARGE"]])
def version(node,s):
    """Sierra version of the account's class. A Cairo 0 class has none and counts as 0.0.0."""
    p=rpc(node,"getClassAt",["latest",hex(s)])["result"].get("sierra_program")
    return tuple(int(x,16) for x in p[:3]) if isinstance(p,list) else (0,0,0)
def senders(node=2,want=5,blocks=400):
    """Recent callers, grouped by whether their account class is charged in Sierra gas (1.7.0 or newer)."""
    h=rpc(node,"blockNumber",[])["result"]; seen=set(); out={"new":[],"old":[]}
    for b in range(h-1,h-blocks,-1):
        for t in rpc(node,"getBlockWithTxs",[{"block_number":b}]).get("result",{}).get("transactions",[]):
            c=t.get("calldata") or []
            if t["type"]!="INVOKE" or t["version"]!="0x3" or len(c)<=4 or int(c[0],16)!=1 or int(c[3],16)+4!=len(c): continue
            s=int(t["sender_address"],16)
            if s in seen: continue
            seen.add(s); v=version(node,s); g=out["new" if v>=(1,7,0) else "old"]
            if len(g)<want: g.append((s,".".join(map(str,v))))
        if min(map(len,out.values()))>=want: break
    return out
def nonce(node,s): return int(rpc(node,"getNonce",["latest",hex(s)])["result"],16)
