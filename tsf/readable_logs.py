"""Bounded offline log normalization. Never infer a root cause from keywords."""
import re
from datetime import datetime

KV = re.compile(r'(\w+)=("(?:\\.|[^"\\])*"|[^\s]+)')
SECRET = re.compile(r'(?i)\b(?:key|password|passwd|secret|token|psk|cookie|authorization)\s*[:=]\s*(?:"[^"]*"|\d+\s+[a-f0-9]{16,}|[^\s]+)')
def redact(s):
    s=re.sub(r'(?i)\bkey\s*[:=]\s*(?:\d+\s+)?[a-f0-9]{2,}(?:[-: ][a-f0-9]{2,}){2,}', '[credential redacted]',s)
    s=re.sub(r'(?i)\bAuthorization\s*:\s*(?:Bearer|Basic)\s+\S+', '[credential redacted]',s)
    return SECRET.sub('[credential redacted]', s)

def normalize(line, number, filename):
    safe = redact(line.rstrip())
    fields = {k:v.strip('"') for k,v in KV.findall(safe)}
    stamp = ''
    if 'date' in fields and 'time' in fields:
        stamp = fields['date']+' '+fields['time']
    else:
        m = re.search(r'\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}', safe)
        if m: stamp = m[0].replace('T',' ')
        else:
            m = re.search(r'\b\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}\s+[AP]M',safe)
            if m:
                try: stamp = datetime.strptime(m[0],'%m/%d/%Y %I:%M:%S %p').isoformat(sep=' ')
                except ValueError: pass
    gp = re.search(r'\b(Debug|Info|Warn(?:ing)?|Error|Critical)\(\d+\):\s*(\d{1,2}/\d{1,2}/\d{2})\s+(\d{2}:\d{2}:\d{2}):(\d{3})',safe,re.I)
    if gp:
        try: stamp=datetime.strptime(gp[2]+' '+gp[3],'%m/%d/%y %H:%M:%S').isoformat(sep=' ')+'.'+gp[4]
        except ValueError: pass
    level = fields.get('level','') or (gp[1].lower() if gp else '')
    if not level:
        m = re.search(r'\t(critical|error|warning|info|debug|notice)\t',safe,re.I)
        if m: level=m[1].lower()
    category = fields.get('subtype','')
    message = fields.get('msg','')
    if 'trace_id' in fields:
        category='Debug flow'
    elif 'vpnstate' in fields or fields.get('srcname')=='sslvpn':
        category='SSL VPN'
    elif re.search(r'\b(?:PanGPS|PanGPA|portal status|gateway status)\b',safe+' '+filename,re.I) or re.search(r'(?:pangps|pangpa)',filename,re.I):
        category='GlobalProtect'
    elif re.search(r'\b(?:proxyid|IKE SA|IPsec SA|dpd:|phase [12])\b',safe,re.I):
        category='IPsec'
    elif re.search(r'\b(?:in|out)\s+\S+\s+->\s+\S+',safe):
        category='Packet capture'
    elif re.search(r'\b(?:forticare|fortiguard|registration)\b',safe,re.I):
        category='Service / licensing'
    return {'File':filename,'Line':number,'Timestamp':stamp,'Level':level or 'unknown',
            'Category':category or 'Other','Event':message or safe[:500],
            'State':fields.get('vpnstate',''),'Tunnel':fields.get('vpntunnel',''),
            'Session':fields.get('sessionid',''),'Trace':fields.get('trace_id',''),
            'Source':fields.get('srcip',''),'Destination':fields.get('dstip',''),
            'Text':safe,'Context':safe}

def vpn_sessions(rows):
    active, result = {}, []
    for r in sorted(rows,key=lambda x:(x['Timestamp'],x['Line'])):
        if not r['Timestamp'] or not r['Tunnel'] or not r['State']: continue
        k=(r['File'],r['Tunnel'])
        if r['State']=='connected':
            active.setdefault(k,r)
        elif r['State']=='disconnected' and k in active:
            start=active.pop(k)
            try: duration=(datetime.fromisoformat(r['Timestamp'])-datetime.fromisoformat(start['Timestamp'])).total_seconds()
            except ValueError: continue
            if duration>=0:
                result.append({'File':k[0],'Tunnel':k[1],'Connected':start['Timestamp'],'Disconnected':r['Timestamp'],'Seconds':duration,'Start line':start['Line'],'End line':r['Line']})
    return result

def scan(stream, filename, max_bytes=32*1024*1024, max_rows=50000):
    rows=[]; total=0; limited=False
    for number in range(1,max_rows+2):
        raw=stream.readline(65537)
        if not raw: break
        total+=len(raw)
        if total>max_bytes or len(rows)>=max_rows or len(raw)>65536:
            limited=True; break
        if b'\x00' in raw: limited=True; break
        line=raw.decode('utf-8',errors='replace')
        if line.strip(): rows.append(normalize(line,number,filename))
    return rows,limited
