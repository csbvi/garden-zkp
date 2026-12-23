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
def senders(node=1,want=5):
    h=rpc(node,"blockNumber",[])["result"]; seen={}
    for b in range(h-1,h-40,-1):
        for t in rpc(node,"getBlockWithTxs",[{"block_number":b}])["result"]["transactions"]:
            c=t.get("calldata") or []
            if t["type"]=="INVOKE" and t["version"]=="0x3" and len(c)>4 and int(c[0],16)==1 and int(c[3],16)+4==len(c): seen[int(t["sender_address"],16)]=1
        if len(seen)>=want: break
    return list(seen)
def nonce(node,s): return int(rpc(node,"getNonce",["latest",hex(s)])["result"],16)
