"""Rule-based security analysis engine (FR-05, FR-06, FR-07).
A single weak indicator (unusual port / unknown IP) is NOT enough for a bad verdict;
verdict comes from the summed score of several indicators (spec 13.3 note)."""
import ipaddress, os
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(__file__)
COMMON_PORTS = {20,21,22,25,53,80,110,123,143,443,465,587,993,995,3389,5228,8080,8443}
BAD_PORTS = {4444,1337,31337,6667,5555,9001,12345,2323}
SUSPICIOUS_PATHS = ("\\temp\\", "\\appdata\\local\\temp", "\\downloads\\", "\\programdata\\", "/tmp/")
SCORE_SUSPICIOUS, SCORE_HIGH = 30, 70
REPEAT_WINDOW_MIN, REPEAT_THRESHOLD = 5, 15

def load_threats():
    path = os.path.join(HERE, "threat_ips.txt")
    if not os.path.exists(path): return set()
    with open(path, encoding="utf-8") as f:
        return {l.strip() for l in f if l.strip() and not l.startswith("#")}

THREATS = load_threats()

def is_external(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified)
    except ValueError:
        return False

def level_for(score: int) -> str:
    return "High Risk" if score >= SCORE_HIGH else "Suspicious" if score >= SCORE_SUSPICIOUS else "Normal"

def analyze(rec: dict, db):
    """Returns (score, level, [(rule, points, reason)])"""
    hits = []
    dst = rec["dst_ip"]
    # TEST-NET ranges are 'reserved' for Python; threat-list match is checked first
    if dst in THREATS:
        hits.append(("THREAT_INTEL", 80, f"عنوان الوجهة {dst} موجود ضمن قائمة التهديدات"))
    elif not is_external(dst):
        return 0, "Normal", hits
    port = int(rec["dst_port"])
    if port in BAD_PORTS:
        hits.append(("BAD_PORT", 30, f"المنفذ {port} يُستخدم عادةً في أدوات التحكم عن بعد/القنوات الخلفية"))
    elif port not in COMMON_PORTS:
        hits.append(("UNUSUAL_PORT", 15, f"منفذ وجهة غير معتاد ({port})"))
    since = (datetime.now(timezone.utc) - timedelta(minutes=REPEAT_WINDOW_MIN)).isoformat()
    n = db.execute("SELECT COUNT(*) FROM connections WHERE dst_ip=? AND first_seen>=?", (dst, since)).fetchone()[0]
    if n + 1 >= REPEAT_THRESHOLD:
        hits.append(("REPEATED_CONN", 25, f"تكرار غير طبيعي: {n+1} اتصال بنفس الوجهة خلال {REPEAT_WINDOW_MIN} دقائق"))
    path = (rec.get("process_path") or "").lower()
    if path and any(p in path for p in SUSPICIOUS_PATHS):
        hits.append(("PROCESS_LOCATION", 20, f"العملية تعمل من مسار غير معتاد: {rec.get('process_path')}"))
    score = sum(h[1] for h in hits)
    if len({h[0] for h in hits}) >= 2:
        score += 10  # correlation bonus: multiple independent indicators
    score = min(score, 100)
    return score, level_for(score), hits
