"""Group diagnostic observations without inferring causality."""
from collections import defaultdict
from tsf.diagnostic_findings import findings

def summarize(rows):
    groups=defaultdict(list)
    for event in findings(rows):
        groups[(event["File"],event["Category"],event["Observation"])].append(event)
    result=[]
    for (file,category,label),events in groups.items():
        stamps=sorted(e["Timestamp"] for e in events if e["Timestamp"])
        result.append({"File":file,"Category":category,"Observation":label,
                       "Occurrences":len(events),"First timestamp":stamps[0] if stamps else "",
                       "Last timestamp":stamps[-1] if stamps else "",
                       "First line":events[0]["Line"],"Last line":events[-1]["Line"]})
    return sorted(result,key=lambda x:(-x["Occurrences"],x["File"],x["Observation"]))

def trace_groups(rows):
    groups=defaultdict(list)
    for row in rows:
        if row.get("Trace"):
            groups[(row["File"],row["Trace"])].append(row)
    return [{"File":file,"Trace":trace,"Events":len(events),
             "First line":events[0]["Line"],"Last line":events[-1]["Line"]}
            for (file,trace),events in groups.items()]
