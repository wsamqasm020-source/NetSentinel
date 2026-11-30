"""Sends test records (normal / suspicious / high-risk) to verify the whole pipeline without waiting for real traffic."""
import os, uuid, requests
from datetime import datetime, timezone
S=os.environ.get("NS_SERVER","http://127.0.0.1:8001")
K=os.environ.get("NS_AGENT_KEY","")
if len(K)<32: raise RuntimeError("NS_AGENT_KEY must match the server key (at least 32 characters)")
H={"X-API-Key":K}
t=datetime.now(timezone.utc).isoformat()
def rec(dst,port,name,path,sent=0):
    return dict(id=str(uuid.uuid4()),src_ip="192.168.1.10",src_port=50000,dst_ip=dst,dst_port=port,protocol="TCP",status="ESTABLISHED",
                pid=1234,process_name=name,process_path=path,first_seen=t,last_seen=t,duration=0,bytes_sent=sent,bytes_recv=0)
recs=[rec("142.250.185.14",443,"chrome.exe","C:\\Program Files\\Google\\Chrome\\chrome.exe"),   # Normal
      rec("45.33.32.156",4444,"update.exe","C:\\Users\\u\\AppData\\Local\\Temp\\update.exe"),   # BAD_PORT+PATH -> Suspicious/High
      rec("8.8.4.4",51234,"app.exe","C:\\Program Files\\app\\app.exe"),                         # unusual port only -> Normal
      rec("203.0.113.66",443,"svchost.exe","C:\\Windows\\System32\\svchost.exe")]               # threat intel -> High Risk
print(requests.post(f"{S}/api/ingest",headers=H,json={"agent_id":"simulator","records":recs}).json())
print(requests.post(f"{S}/api/heartbeat",headers=H,json={"agent_id":"simulator","state":"Monitoring"}).json())
