"""Recognize explicit VPN and service stage messages, without inferring success."""
import re
from collections import Counter
PATTERNS=[
 ("GlobalProtect","Portal",r"\bportal status is (connected|disconnected)\b"),
 ("GlobalProtect","Gateway",r"\bgateway status is (connected|disconnected)\b"),
 ("GlobalProtect","Discovery",r"\b(bForceDiscovery\s*=\s*1|portal discovery)\b"),
 ("VPN","Authentication",r"\b(authentication failed|authentication succeeded|authentication successful)\b"),
 ("VPN","Certificate",r"\b(certificate verification failed|certificate verify failed)\b"),
 ("IPsec","IKE negotiation",r"\b(IKE SA:.*?established \d+/\d+)\b"),
 ("IPsec","Child SA",r"\b(IPsec SA:.*?established \d+/\d+)\b"),
 ("IPsec","Negotiation error",r"\b(NO_PROPOSAL_CHOSEN|TS_UNACCEPTABLE|no proposal chosen)\b"),
 ("Service","Registration",r"\b(registration failed|registration successful|registration succeeded)\b"),
 ("Service","License",r"\b(license expired|license invalid|license valid)\b"),
 ("Service","Connectivity",r"\b(connection timeout|connection timed out)\b"),
]
RULES=[(a,b,re.compile(c,re.I)) for a,b,c in PATTERNS]
def stages(rows):
    result=[]
    for row in rows:
        for product,stage,pattern in RULES:
            match=pattern.search(row["Text"])
            if match:
                result.append({"Product hint":product,"Stage":stage,"Observed message":match[1][:300],
                               "Timestamp":row["Timestamp"],"File":row["File"],"Line":row["Line"]})
        if row.get("State"):
            result.append({"Product hint":"VPN","Stage":"Connection state","Observed message":row["State"],
                           "Timestamp":row["Timestamp"],"File":row["File"],"Line":row["Line"]})
    return sorted(result,key=lambda x:(not bool(x["Timestamp"]),x["Timestamp"],x["File"],x["Line"]))
