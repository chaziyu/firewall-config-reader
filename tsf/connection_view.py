"""Passive, read-only conversation summaries for captured TCP text."""
import re
from collections import defaultdict
PACKET=re.compile(r'(?P<src>\d{1,3}(?:\.\d{1,3}){3}\.\d+)\s*->\s*(?P<dst>\d{1,3}(?:\.\d{1,3}){3}\.\d+):\s*(?P<detail>.*)',re.I)
def conversations(rows):
    groups=defaultdict(list)
    for row in rows:
        m=PACKET.search(row["Text"])
        if not m: continue
        detail=m["detail"]
        flags=set(re.findall(r'\b(syn|ack|rst|fin)\b',detail,re.I))
        flags={f.lower() for f in flags}
        if not flags and not re.search(r'\btcp\b',detail,re.I): continue
        a,b=m["src"],m["dst"]
        key=(row["File"],*sorted((a,b)))
        groups[key].append({"Source":a,"Destination":b,"Flags":", ".join(sorted(flags)) or "TCP","Line":row["Line"],"Timestamp":row["Timestamp"],"Evidence":row["Text"]})
    result=[]
    for (file,a,b),events in groups.items():
        syn=None; reply=False; complete=False; reset=False; fin=False
        for e in events:
            flags=set(e["Flags"].split(", "))
            direction=(e["Source"],e["Destination"])
            if "rst" in flags: reset=True
            if "fin" in flags: fin=True
            if "syn" in flags and "ack" not in flags:
                syn=direction; reply=False
            elif syn and direction==syn[::-1] and {"syn","ack"}<=flags:
                reply=True
            elif syn and direction==syn and reply and "ack" in flags and "syn" not in flags:
                complete=True
        state="Reset observed" if reset else "FIN observed" if fin else "Handshake flags observed" if complete else "Partial handshake evidence" if syn else "State undetermined"
        result.append({"File":file,"Endpoint A":a,"Endpoint B":b,"Observed lines":len(events),"State":state,"Events":events})
    return result
