import os, ipaddress, json
import re
import hmac
from datetime import datetime, timezone
from typing import Optional, List
from fastapi import FastAPI, Depends, Header, HTTPException, Query
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from db import get_db, init_db
from analyzer import analyze

def required_key(name: str) -> str:
    value = os.environ.get(name, "")
    if len(value) < 32:
        raise RuntimeError(f"{name} must be set to a secret of at least 32 characters")
    return value

AGENT_KEY = required_key("NS_AGENT_KEY")   # NFR-02
ADMIN_KEY = required_key("NS_ADMIN_KEY")
if hmac.compare_digest(AGENT_KEY.encode("utf-8"), ADMIN_KEY.encode("utf-8")):
    raise RuntimeError("NS_AGENT_KEY and NS_ADMIN_KEY must be different secrets")
STATIC = os.path.join(os.path.dirname(__file__), "static")

app = FastAPI(title="NetSentinel")
init_db()

def now(): return datetime.now(timezone.utc).isoformat()

def need_agent(x_api_key: str = Header(default="")):
    if not hmac.compare_digest(x_api_key.encode("utf-8"), AGENT_KEY.encode("utf-8")): raise HTTPException(401, "unauthorized agent")
def need_admin(x_api_key: str = Header(default="")):
    if not hmac.compare_digest(x_api_key.encode("utf-8"), ADMIN_KEY.encode("utf-8")): raise HTTPException(401, "unauthorized")

class Rec(BaseModel):
    id: str
    src_ip: str; src_port: int = Field(ge=0, le=65535)
    dst_ip: str; dst_port: int = Field(ge=0, le=65535)
    protocol: str
    status: str = ""
    pid: Optional[int] = None
    process_name: Optional[str] = None
    process_path: Optional[str] = None
    first_seen: str; last_seen: str
    duration: float = 0
    bytes_sent: int = 0; bytes_recv: int = 0
class Batch(BaseModel):
    agent_id: str
    hostname: str = ""
    records: List[Rec]
class Beat(BaseModel):
    agent_id: str; state: str; hostname: str = ""
class TrafficSample(BaseModel):
    agent_id: str
    bytes_sent: int = Field(ge=0)
    bytes_recv: int = Field(ge=0)
class NetworkDevice(BaseModel):
    ip: str
    mac: str
    state: str
    hostname: str = Field(default="", max_length=253)
class NetworkInterface(BaseModel):
    interface_ip: str
    prefix_length: int = Field(ge=1, le=32)
    interface_alias: str = ""
    hostname: str = Field(default="", max_length=253)
    gateway_ip: Optional[str] = None
    clients: List[NetworkDevice] = Field(default_factory=list)
class NetworkSnapshot(BaseModel):
    available: bool
    interfaces: List[NetworkInterface] = Field(default_factory=list)
class Control(BaseModel):
    command: str  # start | stop

# ---------- Agent-facing ----------
@app.post("/api/ingest", dependencies=[Depends(need_agent)])
def ingest(b: Batch):
    db = get_db(); new = upd = 0
    try:
        agent = db.execute(
            "SELECT desired FROM agent_state WHERE agent_id=?",
            (b.agent_id,),
        ).fetchone()
        if agent is not None and agent["desired"] == "stop":
            return {"new": 0, "updated": 0, "ignored": len(b.records)}
        for r in b.records:                                   # FR-04 validate then store
            try: ipaddress.ip_address(r.src_ip); ipaddress.ip_address(r.dst_ip)
            except ValueError: continue
            if r.protocol.upper() not in ("TCP", "UDP"): continue
            d = r.model_dump()
            exists = db.execute("SELECT 1 FROM connections WHERE id=?", (r.id,)).fetchone()
            if exists:
                db.execute("UPDATE connections SET last_seen=?,duration=?,status=?,bytes_sent=bytes_sent+?,bytes_recv=bytes_recv+? WHERE id=?",
                           (r.last_seen, r.duration, r.status, r.bytes_sent, r.bytes_recv, r.id)); upd += 1
                continue
            score, level, hits = analyze(d, db)
            db.execute("""INSERT INTO connections(id,agent_id,src_ip,src_port,dst_ip,dst_port,protocol,status,pid,
                process_name,process_path,first_seen,last_seen,duration,bytes_sent,bytes_recv,risk_level,score)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (r.id,b.agent_id,r.src_ip,r.src_port,r.dst_ip,r.dst_port,r.protocol.upper(),r.status,r.pid,
                 r.process_name,r.process_path,r.first_seen,r.last_seen,r.duration,r.bytes_sent,r.bytes_recv,level,score))
            if level != "Normal":                              # FR-07
                for rule, pts, reason in hits:
                    db.execute("INSERT INTO alerts(connection_id,alert_type,severity_score,reason,created_at) VALUES(?,?,?,?,?)",
                               (r.id, rule, pts, reason, now()))
            new += 1
        db.commit()
    except Exception:
        db.rollback(); raise                                   # NFR-03 no corrupted partial writes
    finally: db.close()
    return {"new": new, "updated": upd}

@app.post("/api/heartbeat", dependencies=[Depends(need_agent)])
def heartbeat(h: Beat):
    db = get_db()
    db.execute("""INSERT INTO agent_state(agent_id,state,last_heartbeat,hostname) VALUES(?,?,?,?)
        ON CONFLICT(agent_id) DO UPDATE SET state=excluded.state,last_heartbeat=excluded.last_heartbeat,hostname=excluded.hostname""",
        (h.agent_id, h.state, now(), h.hostname))
    row = db.execute("SELECT desired FROM agent_state WHERE agent_id=?", (h.agent_id,)).fetchone()
    db.commit(); db.close()
    return {"command": row["desired"]}

@app.post("/api/traffic/sample", dependencies=[Depends(need_agent)])
def traffic_sample(sample: TrafficSample):
    db = get_db()
    db.execute(
        "INSERT INTO traffic_samples(agent_id,sampled_at,bytes_sent,bytes_recv) VALUES(?,?,?,?)",
        (sample.agent_id, now(), sample.bytes_sent, sample.bytes_recv),
    )
    db.execute("DELETE FROM traffic_samples WHERE sampled_at < strftime('%Y-%m-%dT%H:%M', 'now','-7 days')")
    db.commit()
    db.close()
    return {"ok": True}

@app.post("/api/network/snapshot", dependencies=[Depends(need_agent)])
def network_snapshot(s: NetworkSnapshot):
    if len(s.interfaces) > 32:
        raise HTTPException(422, "too many network interfaces")
    if s.available != bool(s.interfaces):
        raise HTTPException(422, "available must match the supplied network interfaces")
    networks = []
    total_devices = 0
    for interface in s.interfaces:
        try:
            interface_ip = ipaddress.IPv4Address(interface.interface_ip)
            network = ipaddress.IPv4Network(f"{interface_ip}/{interface.prefix_length}", strict=False)
        except ipaddress.AddressValueError:
            raise HTTPException(422, "invalid interface IPv4 address")
        except ipaddress.NetmaskValueError:
            raise HTTPException(422, "invalid interface network prefix")
        if len(interface.clients) > 256:
            raise HTTPException(422, "too many devices on one interface")
        total_devices += len(interface.clients)
        if total_devices > 1024:
            raise HTTPException(422, "too many network devices")
        networks.append((interface, interface_ip, network))
    timestamp = now()
    db = get_db()
    try:
        db.execute("UPDATE network_devices SET present=0")
        valid_interfaces = []
        for interface, interface_ip, network in networks:
            alias = interface.interface_alias[:128]
            valid_interfaces.append({
                "interface_ip": str(interface_ip),
                "prefix_length": interface.prefix_length,
                "interface_alias": alias,
                "hostname": interface.hostname.strip()[:253],
                "gateway_ip": interface.gateway_ip,
            })
            if interface.gateway_ip is not None:
                try:
                    gateway = ipaddress.IPv4Address(interface.gateway_ip)
                except ipaddress.AddressValueError:
                    raise HTTPException(422, "invalid gateway IPv4 address")
                if gateway not in network:
                    raise HTTPException(422, "gateway address is outside the interface subnet")
            for client in interface.clients:
                try:
                    address = ipaddress.IPv4Address(client.ip)
                except ipaddress.AddressValueError:
                    raise HTTPException(422, "invalid device IPv4 address")
                mac = client.mac.upper().replace(":", "-")
                if (not re.fullmatch(r"(?:[0-9A-F]{2}-){5}[0-9A-F]{2}", mac)
                        or int(mac[:2], 16) & 1 or mac == "00-00-00-00-00-00"
                        or client.state.lower() in ("incomplete", "unreachable")):
                    raise HTTPException(422, "invalid unicast device MAC address")
                if (address not in network or address == interface_ip or address.is_multicast
                        or address == network.network_address or address == network.broadcast_address):
                    raise HTTPException(422, "device address is outside the interface subnet")
                db.execute("""INSERT INTO network_devices(interface_ip,ip,mac,state,interface_alias,hostname,first_seen,last_seen,present)
                    VALUES(?,?,?,?,?,?,?,?,1)
                    ON CONFLICT(interface_ip,ip,mac) DO UPDATE SET
                    state=excluded.state,interface_alias=excluded.interface_alias,hostname=excluded.hostname,
                    last_seen=excluded.last_seen,present=1""",
                    (str(interface_ip), str(address), mac, client.state[:32], alias,
                     client.hostname.strip()[:253], timestamp, timestamp))
        db.execute("""INSERT INTO network_scan_state(id,available,interfaces_json,last_scan,device_count)
            VALUES(1,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET available=excluded.available,interfaces_json=excluded.interfaces_json,
            last_scan=excluded.last_scan,device_count=excluded.device_count""",
            (int(s.available), json.dumps(valid_interfaces), timestamp, total_devices))
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
    return {"ok": True, "interfaces": len(networks), "devices": total_devices}

# ---------- Dashboard-facing ----------
@app.post("/api/control", dependencies=[Depends(need_admin)])        # FR-10
def control(c: Control):
    if c.command not in ("start", "stop"): raise HTTPException(400, "bad command")
    db = get_db(); db.execute("UPDATE agent_state SET desired=?", (c.command,)); db.commit(); db.close()
    return {"ok": True, "command": c.command}

@app.post("/api/reset", dependencies=[Depends(need_admin)])
def reset_data():
    db = get_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute("UPDATE agent_state SET state='Stopped',desired='stop'")
        db.execute("DELETE FROM alerts")
        db.execute("DELETE FROM connections")
        db.execute("DELETE FROM traffic_samples")
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
    return {"ok": True, "monitoring": "stopped"}

@app.get("/api/status", dependencies=[Depends(need_admin)])
def status():
    db = get_db(); rows = [dict(r) for r in db.execute("SELECT * FROM agent_state")]; db.close()
    for r in rows:
        try: r["online"] = (datetime.now(timezone.utc) - datetime.fromisoformat(r["last_heartbeat"])).total_seconds() < 20
        except Exception: r["online"] = False
    return rows

@app.get("/api/network/devices", dependencies=[Depends(need_admin)])
def network_devices():
    db = get_db()
    scan = db.execute("SELECT * FROM network_scan_state WHERE id=1").fetchone()
    clients = [dict(row) for row in db.execute(
        """SELECT interface_ip,interface_alias,ip,mac,state,hostname,first_seen,last_seen
        FROM network_devices WHERE present=1 ORDER BY interface_alias,ip""")]
    db.close()
    if scan is None:
        return {"available": False, "interfaces": [], "last_scan": None, "devices": []}
    return {"available": bool(scan["available"]), "interfaces": json.loads(scan["interfaces_json"]),
            "last_scan": scan["last_scan"], "devices": clients}

@app.get("/api/traffic", dependencies=[Depends(need_admin)])
def traffic():
    db = get_db()
    rows = [dict(row) for row in db.execute(
        """SELECT substr(sampled_at,1,16) AS minute,
                  SUM(bytes_sent) AS bytes_sent, SUM(bytes_recv) AS bytes_recv
           FROM traffic_samples
           WHERE sampled_at >= strftime('%Y-%m-%dT%H:%M', 'now','-30 minutes')
           GROUP BY minute ORDER BY minute"""
    )]
    db.close()
    return rows

@app.get("/api/connections", dependencies=[Depends(need_admin)])     # FR-08/09
def connections(level: str = "", q: str = "", limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
    sql, args = "SELECT * FROM connections WHERE 1=1", []
    if level: sql += " AND risk_level=?"; args.append(level)
    if q:
        sql += " AND (dst_ip LIKE ? OR process_name LIKE ? OR CAST(dst_port AS TEXT)=?)"
        args += [f"%{q}%", f"%{q}%", q]
    sql += " ORDER BY last_seen DESC LIMIT ? OFFSET ?"; args += [limit, offset]
    db = get_db(); rows = [dict(r) for r in db.execute(sql, args)]; db.close(); return rows

@app.get("/api/connections/{cid}", dependencies=[Depends(need_admin)])
def connection_detail(cid: str):
    db = get_db()
    c = db.execute("SELECT * FROM connections WHERE id=?", (cid,)).fetchone()
    if not c: raise HTTPException(404)
    a = [dict(r) for r in db.execute("SELECT * FROM alerts WHERE connection_id=?", (cid,))]
    db.close(); return {"connection": dict(c), "alerts": a}

@app.get("/api/alerts", dependencies=[Depends(need_admin)])
def alerts(limit: int = Query(100, le=500)):
    db = get_db()
    rows = [dict(r) for r in db.execute("""SELECT a.*, c.dst_ip, c.dst_port, c.process_name, c.risk_level
        FROM alerts a JOIN connections c ON c.id=a.connection_id ORDER BY a.id DESC LIMIT ?""", (limit,))]
    db.close(); return rows

@app.get("/api/stats", dependencies=[Depends(need_admin)])
def stats():
    db = get_db()
    lv = {r[0]: r[1] for r in db.execute("SELECT risk_level, COUNT(*) FROM connections GROUP BY risk_level")}
    total = sum(lv.values())
    top = [dict(r) for r in db.execute("""SELECT dst_ip, COUNT(*) n, MAX(score) max_score FROM connections
        GROUP BY dst_ip ORDER BY n DESC LIMIT 8""")]
    tl = [dict(r) for r in db.execute("""SELECT substr(first_seen,12,5) minute, risk_level, COUNT(*) n FROM connections
        WHERE first_seen >= strftime('%Y-%m-%dT%H:%M', 'now','-30 minutes') GROUP BY minute, risk_level ORDER BY minute""")]
    ac = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    # Get connected agents info
    agents = [dict(r) for r in db.execute("""SELECT agent_id, hostname, state, last_heartbeat 
        FROM agent_state ORDER BY last_heartbeat DESC""")]
    db.close()
    return {"total": total, "levels": lv, "alerts": ac, "top_destinations": top, "timeline": tl, "agents": agents}

app.mount("/static", StaticFiles(directory=STATIC), name="static")
@app.get("/")
def index():
    return FileResponse(
        os.path.join(STATIC, "index.html"),
        headers={"Cache-Control": "no-store, no-cache, must-revalidate", "Pragma": "no-cache"},
    )
