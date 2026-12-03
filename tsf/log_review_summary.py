"""Read-only summaries of explicit diagnostic observations."""
import re
from collections import Counter
from tsf.diagnostic_findings import findings

def capture_summary(rows):
    counts=Counter()
    for row in rows:
        if row.get("Category")!="Packet capture": continue
        text=row["Text"]
        if re.search(r'\b(?:icmp|icmp6)\b',text,re.I): kind="ICMP"
        elif re.search(r'\b(?:udp)\b',text,re.I): kind="UDP"
        elif re.search(r'\b(?:tcp|syn|ack|rst|fin)\b',text,re.I): kind="TCP"
        else: kind="Unclassified"
        counts[(row["File"],kind)]+=1
    return [{"File":f,"Protocol hint":p,"Observed lines":n} for (f,p),n in sorted(counts.items())]

def tunnel_summary(rows):
    result=[]
    for row in rows:
        for m in re.finditer(r'\b(IKE|IPsec) SA:\s*created\s+(\d+)/(\d+)\s+established\s+(\d+)/(\d+)',row["Text"],re.I):
            result.append({"File":row["File"],"Line":row["Line"],"SA type":m[1],"Created":m[2]+"/"+m[3],"Established":m[4]+"/"+m[5],"Timestamp":row["Timestamp"]})
    return result

def review_checks(rows):
    checks={
      "Proposal mismatch reported":"Compare approved VPN configuration and vendor documentation at both endpoints.",
      "Selector mismatch reported":"Ask the authorized administrator to verify the configured traffic selectors at both endpoints.",
      "Portal reported unresponsive":"Compare client and service availability records for the same time window.",
      "Certificate verification failure":"Review certificate validity and trust configuration with the administrator.",
      "Connection timeout reported":"Check service availability and correlate timestamps with endpoint logs.",
      "Explicit policy denial":"Ask the administrator to confirm whether the recorded denial matches the intended security policy.",
    }
    return [{"Observation":label,"Suggested review":checks[label],"Occurrences":n} for label,n in Counter(e["Observation"] for e in findings(rows)).items() if label in checks]
