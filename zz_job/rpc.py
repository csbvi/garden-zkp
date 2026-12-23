import json,time
import urllib.error,urllib.request
N=["https://sepolia.starkscan.co/rpc/v0_10/SN_SEPOLIA","https://starknet-sepolia-rpc.publicnode.com",
   "https://api.zan.top/public/starknet-sepolia/rpc/v0_10"]
def rpc(n,m,p):
    r=urllib.request.Request(N[n],json.dumps(dict(id=1,jsonrpc="2.0",method="starknet_"+m,params=p)).encode(),{"Content-Type":"application/json","User-Agent":"readiness-check"})
    for k in range(4):
        try: return json.loads(urllib.request.urlopen(r,timeout=90).read())
        except urllib.error.HTTPError as e:
            if e.code!=429: return {"error":f"HTTP {e.code} {e.read()[:300]}"}
            time.sleep(8)
    return {"error":"rate limited"}
