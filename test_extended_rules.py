import re, sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
import pandas as pd

src = open('mini_SOC.py', encoding='utf-8').read()

# Pull the REAL code of the helper get_field and the extended block
def between(start, end):
    a = src.index(start); b = src.index(end, a); return src[a:b]

ns = {
    're': re, 'ET': ET, 'datetime': datetime, 'timezone': timezone, 'pd': pd,
    'TIME_FORMAT': "%Y-%m-%d %H:%M:%S",
    'EVENT_COLUMNS': ["Time","Event ID","Username","Source IP","Status"],
    'ALERT_COLUMNS': ["Alert ID","Time","Severity","Source IP","Description"],
}
exec(between("def get_field", "# ============================================================\n# READ WINDOWS SECURITY EVENTS"), ns)
exec(between("# EXTENDED DETECTION RULES", "# ============================================================\n# CLEAR STATE"), ns)
detect = ns['detect_extended_alerts']; parse = ns['parse_extended_security_event']

COLS = ns['EXT_COLUMNS']
def ev(t, eid, user="Unknown", ip="N/A", status="Info", subject="Unknown", lt="Unknown", group="Unknown", detail=""):
    return dict(zip(COLS, [t, eid, user, ip, status, subject, lt, group, detail]))
def run(rows): return detect(pd.DataFrame(rows, columns=COLS))
def ids(df): return sorted(df["Alert ID"].tolist())

results = []
def check(name, cond):
    results.append((name, bool(cond))); print(("PASS " if cond else "FAIL ") + name)

D = "2026-11-30"   # a Monday
# ---- empty / malformed
check("empty df -> empty alerts", run([]).empty and list(run([]).columns)==ns['ALERT_COLUMNS'])
check("bad time rows ignored", run([ev("garbage",4625,"bob","1.1.1.1","Failed")]).empty)
check("missing columns tolerated", not detect(pd.DataFrame([{"Time":f"{D} 10:00:00","Event ID":1102,"Username":"x"}])).empty)

# ---- 1003 / 1004 single events
a = run([ev(f"{D} 10:00:00",4624,"alice","10.0.0.5","Success",lt="2")])
check("1003 interactive success -> Low", ids(a)==[1003] and a.iloc[0]["Severity"]=="Low")
a = run([ev(f"{D} 10:00:00",4624,"alice","10.0.0.5","Success",lt="3")])
check("network logon type 3 ignored", a.empty)
a = run([ev(f"{D} 10:00:00",4624,"SYSTEM","-","Success",lt="2"), ev(f"{D} 10:00:01",4624,"WIN$","-","Success",lt="2")])
check("service/machine accounts ignored", a.empty)
a = run([ev(f"{D} 10:00:00",4625,"bob","10.0.0.9","Failed")])
check("1004 single failed logon -> Low", ids(a)==[1004])

# ---- 1005 repeated (3-4) vs 1006 brute force (5+)
rows = [ev(f"{D} 10:0{i}:00",4625,"bob","10.0.0.9","Failed") for i in range(3)]
a = run(rows); check("3 failures/5min -> only 1005 (no 1004 dup)", ids(a)==[1005])
rows = [ev(f"{D} 10:0{i}:00",4625,"bob","10.0.0.9","Failed") for i in range(5)]
a = run(rows); check("5 failures/5min -> only 1006 High", ids(a)==[1006] and a.iloc[0]["Severity"]=="High")
rows = [ev(f"{D} 10:0{i}:00",4625,"bob","10.0.0.9","Failed") for i in range(4)]
a = run(rows); check("4 failures -> 1005 not 1006", ids(a)==[1005])
rows = [ev(f"{D} 10:{i*2:02d}:00",4625,"bob","10.0.0.9","Failed") for i in range(5)]  # 0..8 min
a = run(rows); check("5 failures spread over 8 min -> no 1006", 1006 not in ids(a))
rows = [ev(f"{D} 10:0{i}:00",4625,"bob","10.0.0.9","Failed") for i in range(4)]+[ev(f"{D} 10:04:30",4625,"bob","10.0.0.9","Failed")]
a = run(rows); check("exactly 5 within 4.5 min -> 1006", ids(a)==[1006])
rows = [ev(f"{D} 10:00:00",4625,"bob","1.1.1.1","Failed"),ev(f"{D} 10:05:00",4625,"bob","1.1.1.1","Failed")]
rows += [ev(f"{D} 10:05:00",4625,"bob","1.1.1.1","Failed")]*3
check("boundary: 5 failures exactly 5:00 apart counted", 1006 in ids(run(rows)))
rows = [ev(f"{D} 10:00:00",4625,"bob","1.1.1.1","Failed")]*4+[ev(f"{D} 10:05:01",4625,"bob","1.1.1.1","Failed")]
check("boundary: 5th failure at 5:01 -> no 1006", 1006 not in ids(run(rows)))
rows = [ev(f"{D} 10:0{i}:00",4625,"Bob" if i%2 else "bob","10.0.0.9","Failed") for i in range(5)]
check("account case-insensitive correlation", ids(run(rows))==[1006])
rows = [ev(f"{D} 10:0{i}:00",4625,"Unknown","10.0.0.9","Failed") for i in range(6)]
check("unknown account not correlated as one account", 1006 not in ids(run(rows)))

# ---- 1007 success after failures (rules 4 and 18)
rows = [ev(f"{D} 10:0{i}:00",4625,"bob","10.0.0.9","Failed") for i in range(3)] + [ev(f"{D} 10:05:00",4624,"bob","10.0.0.9","Success",lt="3")]
a = run(rows); check("1007 success after 3 failures (+1005)", ids(a)==[1005,1007])
rows = [ev(f"{D} 10:0{i}:00",4625,"bob","10.0.0.9","Failed") for i in range(2)] + [ev(f"{D} 10:05:00",4624,"bob","10.0.0.9","Success",lt="3")]
check("2 failures then success -> no 1007", 1007 not in ids(run(rows)))
rows = [ev(f"{D} 10:0{i}:00",4625,"bob","10.0.0.9","Failed") for i in range(3)] + [ev(f"{D} 10:30:00",4624,"bob","10.0.0.9","Success",lt="3")]
check("success 28 min after failures -> no 1007", 1007 not in ids(run(rows)))
rows = [ev(f"{D} 10:0{i}:00",4625,"bob","10.0.0.9","Failed") for i in range(3)] + [ev(f"{D} 10:05:00",4624,"carol","10.0.0.9","Success",lt="3")]
check("success on different account -> no 1007", 1007 not in ids(run(rows)))
rows = [ev(f"{D} 10:0{i}:00",4625,"bob","10.0.0.9","Failed") for i in range(3)] + [ev(f"{D} 10:05:00",4624,"bob","10.0.0.9","Success",lt="3"), ev(f"{D} 10:06:00",4624,"bob","10.0.0.9","Success",lt="3")]
check("1007 not repeated for later logons of same run", ids(run(rows)).count(1007)==1)

# ---- 1008 spray, 1019 multi-account + success
users = ["a","b","c"]
rows = [ev(f"{D} 10:0{i}:00",4625,u,"10.0.0.99","Failed") for i,u in enumerate(users)]
a = run(rows); check("1008 spray 3 accounts same source (no 1004 dup)", ids(a)==[1008])
rows = [ev(f"{D} 10:0{i}:00",4625,u,"10.0.0.99","Failed") for i,u in enumerate(["a","b"])]
check("2 accounts -> no spray", 1008 not in ids(run(rows)))
rows = [ev(f"{D} 10:0{i}:00",4625,u,f"10.0.0.{i}","Failed") for i,u in enumerate(users)]
check("3 accounts from 3 different sources -> no spray", 1008 not in ids(run(rows)))
rows = [ev(f"{D} 10:0{i}:00",4625,u,"::1","Failed") for i,u in enumerate(users)]
check("loopback source not treated as spray", 1008 not in ids(run(rows)))
rows = [ev(f"{D} 10:0{i}:00",4625,u,"10.0.0.99","Failed") for i,u in enumerate(users)] + [ev(f"{D} 10:04:00",4624,"c","10.0.0.99","Success",lt="3")]
a = run(rows); check("1019 spray then success from same source (+1008)", ids(a)==[1008,1019])
rows = [ev(f"{D} 10:00:00",4624,"c","10.0.0.99","Success",lt="3")] + [ev(f"{D} 10:0{i+1}:00",4625,u,"10.0.0.99","Failed") for i,u in enumerate(users)]
check("success BEFORE failures -> no 1019", 1019 not in ids(run(rows)))

# ---- 1009 off hours
a = run([ev(f"{D} 23:30:00",4624,"alice","10.0.0.5","Success",lt="10")])
check("1009 off-hours RDP logon (and no 1003 dup)", ids(a)==[1009])
a = run([ev(f"{D} 12:00:00",4624,"alice","10.0.0.5","Success",lt="10")])
check("in-hours logon -> 1003 only", ids(a)==[1003])
a = run([ev("2026-11-29 12:00:00",4624,"alice","10.0.0.5","Success",lt="2")])  # Sunday
check("weekend logon -> 1009", ids(a)==[1009])
a = run([ev(f"{D} 18:00:00",4624,"alice","x","Success",lt="2"), ev(f"{D} 07:59:59",4624,"alice","x","Success",lt="2")])
check("18:00:00 and 07:59:59 are off-hours (END exclusive)", ids(a)==[1009,1009])
a = run([ev(f"{D} 08:00:00",4624,"alice","x","Success",lt="2")])
check("08:00:00 is in hours", ids(a)==[1003])
a = run([ev(f"{D} 03:00:00",4624,"alice","x","Success",lt="3")])
check("network logon at 3am not flagged (type 3)", a.empty)

# ---- 1010
a = run([ev(f"{D} 10:00:00",4672,"alice")]); check("1010 special privileges Low", ids(a)==[1010] and a.iloc[0]["Severity"]=="Low")
a = run([ev(f"{D} 10:00:00",4672,"SYSTEM"),ev(f"{D} 10:00:00",4672,"WIN$")]); check("4672 for SYSTEM/machine ignored", a.empty)

# ---- 1011 / 1013 / 1012
a = run([ev(f"{D} 10:00:00",4732,"bob",subject="admin",group="Administrators",detail="S-1-5-32-544")])
check("1011 added to Administrators", ids(a)==[1011] and a.iloc[0]["Severity"]=="High")
a = run([ev(f"{D} 10:00:00",4732,"bob",subject="admin",group="Administratoren",detail="S-1-5-32-544")])
check("1011 detects admin group by SID (localized name)", ids(a)==[1011])
a = run([ev(f"{D} 10:00:00",4732,"bob",subject="admin",group="Users",detail="S-1-5-32-545")])
check("non-privileged group ignored", a.empty)
a = run([ev(f"{D} 10:00:00",4732,"bob",group="Backup Operators",detail="S-1-5-32-551")])
check("1013 4732 into Backup Operators (not 1011)", ids(a)==[1013])
a = run([ev(f"{D} 10:00:00",4728,"bob",group="Domain Admins",detail="S-1-5-21-x-512")])
check("1013 4728 Domain Admins", ids(a)==[1013])
a = run([ev(f"{D} 10:00:00",4756,"bob",group="Schema Admins",detail="S-1-5-21-x-518")])
check("1013 4756 Schema Admins", ids(a)==[1013])
a = run([ev(f"{D} 10:00:00",4726,"olduser",subject="admin")])
check("1012 account deleted Medium", ids(a)==[1012] and a.iloc[0]["Severity"]=="Medium")

# ---- 4720 handled by existing 1002 only
a = run([ev(f"{D} 10:00:00",4720,"newuser",subject="admin")])
check("4720 alone produces NO extended alert (existing 1002 owns it)", a.empty)

# ---- 1014..1018
check("1014 log cleared", ids(run([ev(f"{D} 10:00:00",1102,"admin")]))==[1014])
check("1015 defender threat", ids(run([ev(f"{D} 10:00:00",1116,"u",group="Trojan:Win32/Test",detail="Severe | C:\\x.exe")]))==[1015])
check("1016 defender RTP disabled", ids(run([ev(f"{D} 10:00:00",5001)]))==[1016])
a = run([ev(f"{D} 10:00:00",7045,"LocalSystem",group="MySvc",detail="C:\\Program Files\\App\\svc.exe")])
check("1017 new service Medium", ids(a)==[1017] and a.iloc[0]["Severity"]=="Medium")
a = run([ev(f"{D} 10:00:00",7045,"LocalSystem",group="Evil",detail="cmd.exe /c C:\\Users\\bob\\AppData\\Local\\Temp\\x.exe")])
check("1017 suspicious service High", ids(a)==[1017] and a.iloc[0]["Severity"]=="High")
check("1018 suspicious task alerts", ids(run([ev(f"{D} 10:00:00",4698,"bob",subject="bob",group="Upd",detail="powershell")]))==[1018])
check("1018 benign task (no indicators) ignored", run([ev(f"{D} 10:00:00",4698,"SYSTEM",subject="SYSTEM",group="Updater",detail="")]).empty)

# ---- 1020
rows = [ev(f"{D} 10:00:00",4720,"newadmin",subject="admin"),
        ev(f"{D} 10:00:30",4732,"newadmin",subject="admin",group="Administrators",detail="S-1-5-32-544"),
        ev(f"{D} 10:20:00",4672,"newadmin")]
a = run(rows); check("1020 create+admin-add then privileged use (with 1011,1010)", ids(a)==[1010,1011,1020,1020])
rows = [ev(f"{D} 10:00:00",4720,"newuser",subject="admin"), ev(f"{D} 11:30:00",4672,"newuser")]
check("privileged use 90 min later -> no 1020", 1020 not in ids(run(rows)))
rows = [ev(f"{D} 10:00:00",4720,"newuser",subject="admin"), ev(f"{D} 10:10:00",4672,"someoneelse")]
check("privileged use by different account -> no 1020", 1020 not in ids(run(rows)))
rows = [ev(f"{D} 10:10:00",4672,"newuser"), ev(f"{D} 10:20:00",4720,"newuser",subject="admin")]
check("activity BEFORE change -> no 1020", 1020 not in ids(run(rows)))
rows = [ev(f"{D} 10:00:00",4720,"newuser",subject="admin"), ev(f"{D} 10:10:00",4698,"newuser",subject="newuser",group="t",detail="")]
check("1020 triggers on scheduled task creation by new account", 1020 in ids(run(rows)))

# ---- parser tests on realistic English messages (written from the documented message layouts)
m4732 = """A member was added to a security-enabled local group.

Subject:
\tSecurity ID:\t\tS-1-5-21-1-2-3-1001
\tAccount Name:\t\tadmin
\tAccount Domain:\t\tPC
\tLogon ID:\t\t0x1234

Member:
\tSecurity ID:\t\tS-1-5-21-1-2-3-1005
\tAccount Name:\t\t-

Group:
\tSecurity ID:\t\tS-1-5-32-544
\tGroup Name:\t\tAdministrators
\tGroup Domain:\t\tBuiltin

Additional Information:
\tPrivileges:\t\t-
"""
r = parse(4732, m4732)
check("parse 4732: group/SID/subject, member falls back to SID when name is '-'",
      r["Group"]=="Administrators" and r["Detail"]=="S-1-5-32-544" and r["Subject"]=="admin" and r["Username"]=="S-1-5-21-1-2-3-1005")
m4726 = """A user account was deleted.

Subject:
\tSecurity ID:\t\tS-1-5-21-1
\tAccount Name:\t\tadmin
\tAccount Domain:\t\tPC
\tLogon ID:\t\t0x1

Target Account:
\tSecurity ID:\t\tS-1-5-21-1-1007
\tAccount Name:\t\ttempuser
\tAccount Domain:\t\tPC

Additional Information:
\tPrivileges\t\t-
"""
r = parse(4726, m4726); check("parse 4726", r["Username"]=="tempuser" and r["Subject"]=="admin")
m1102 = """The audit log was cleared.
Subject:
\tSecurity ID:\tS-1-5-21-1-500
\tAccount Name:\tadmin
\tDomain Name:\tPC
\tLogon ID:\t0x3e7
"""
r = parse(1102, m1102); check("parse 1102", r["Username"]=="admin")
m4672 = """Special privileges assigned to new logon.

Subject:
\tSecurity ID:\t\tS-1-5-21-1-1001
\tAccount Name:\t\talice
\tAccount Domain:\t\tPC
\tLogon ID:\t\t0x9

Privileges:\t\tSeSecurityPrivilege
\t\t\tSeBackupPrivilege
"""
r = parse(4672, m4672); check("parse 4672", r["Username"]=="alice")
m4624 = """An account was successfully logged on.

Subject:
\tSecurity ID:\t\tS-1-5-18
\tAccount Name:\t\tPC$
\tLogon ID:\t\t0x3E7

Logon Information:
\tLogon Type:\t\t10
\tRestricted Admin Mode:\t-

New Logon:
\tSecurity ID:\t\tS-1-5-21-1-1001
\tAccount Name:\t\talice
\tAccount Domain:\t\tPC

Process Information:
\tProcess ID:\t\t0x4

Network Information:
\tWorkstation Name:\tPC
\tSource Network Address:\t192.168.1.50
\tSource Port:\t\t5555

Detailed Authentication Information:
\tLogon Process:\t\tUser32
"""
r = parse(4624, m4624); check("parse 4624 (user, logon type, ip)", r["Username"]=="alice" and r["Logon Type"]=="10" and r["Source IP"]=="192.168.1.50")
m4698 = """A scheduled task was created.

Subject:
\tSecurity ID:\t\tS-1-5-21-1-1001
\tAccount Name:\t\tbob
\tAccount Domain:\t\tPC
\tLogon ID:\t\t0x1

Task Information:
\tTask Name: \t\t\\Updater
\tTask Content: \t\t<Exec><Command>powershell.exe</Command><Arguments>-enc AAAA</Arguments></Exec>
"""
r = parse(4698, m4698); check("parse 4698 extracts task + indicators", r["Group"]=="\\Updater" and "powershell" in r["Detail"] and r["Subject"]=="bob")
r = parse(4732, None); check("parse handles None message", r["Username"]=="Unknown")
r = parse(4624, "garbage"); check("parse handles garbage message", r["Username"]=="Unknown")

# ---- Defender XML parsing
xml = '''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>1116</EventID><TimeCreated SystemTime="2026-11-30T10:11:12.1234567Z"/></System><EventData><Data Name="Threat Name">Trojan:Test</Data><Data Name="Severity Name">Severe</Data><Data Name="Path">C:\\bad.exe</Data><Data Name="Detection User">PC\\bob</Data></EventData></Event>'''
t, eid, f = ns['parse_defender_event'](xml)
check("parse Defender 1116 XML", eid==1116 and f["Threat Name"]=="Trojan:Test" and re.match(r"2026-11-30 \d\d:11:12", t))
check("Defender XML malformed -> None", ns['parse_defender_event']("<not xml")is None)

fails = [n for n,ok in results if not ok]
print(f"\n{len(results)-len(fails)}/{len(results)} passed"); sys.exit(1 if fails else 0)
