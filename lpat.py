#!/usr/bin/env python3
"""LPAT: read-only Linux privilege-escalation security auditor."""
import argparse, datetime, grp, html, json, os, platform, pwd, re, shutil
import socket, stat, subprocess, sys
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.0.0"
SKIP = {"/proc", "/sys", "/dev", "/run", "/var/run", "/snap"}

def cmd(args, timeout=8):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                           check=False, env={**os.environ, "LC_ALL": "C"})
        return (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired):
        return ""

def item(check, title, severity, detail, evidence="", fix=""):
    return dict(check=check, title=title, severity=severity, detail=detail[:1200],
                evidence=evidence[:1200], recommendation=fix[:1200])

def score(rows):
    return {s: sum(x["severity"] == s for x in rows)
            for s in ("Critical", "High", "Medium", "Low", "Info")}

def st(path):
    try: return path.stat()
    except OSError: return None

def system_info():
    try: user = pwd.getpwuid(os.getuid()).pw_name
    except Exception: user = str(os.getuid())
    try: groups = [grp.getgrgid(g).gr_name for g in os.getgroups()]
    except Exception: groups = []
    return dict(hostname=socket.gethostname(), user=user, uid=os.getuid(),
                groups=groups, is_root=(os.geteuid() == 0), kernel=platform.release(),
                platform=platform.platform(),
                os_release=Path("/etc/os-release").read_text(errors="replace")[:1500]
                if Path("/etc/os-release").exists() else "Unavailable",
                scan_time=datetime.datetime.now(datetime.timezone.utc).isoformat())

def scan_suid(root):
    out = []
    for cur, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if str(Path(cur) / d) not in SKIP]
        for name in names:
            p = Path(cur) / name; x = st(p)
            if x and stat.S_ISREG(x.st_mode) and x.st_mode & (stat.S_ISUID | stat.S_ISGID):
                bits = "SUID" if x.st_mode & stat.S_ISUID else ""
                bits += "/SGID" if x.st_mode & stat.S_ISGID else ""
                out.append(item("SUID/SGID", bits + " binary discovered", "Medium",
                    "Special permission bits are set. Presence alone is not proof of a vulnerability.",
                    f"{p} | mode={oct(stat.S_IMODE(x.st_mode))}",
                    "Confirm the binary is required and patched; remove unnecessary special bits through an approved change."))
                if len(out) >= 250: return out
    return out

def scan_writable(root):
    out = []
    for raw in ("/etc", "/usr/local", "/opt", "/var/spool/cron", "/var/log"):
        top = root / raw.lstrip("/")
        if not top.exists(): continue
        for cur, dirs, names in os.walk(top, followlinks=False):
            for name in names:
                p = Path(cur) / name; x = st(p)
                if x and stat.S_ISREG(x.st_mode) and x.st_mode & stat.S_IWOTH:
                    out.append(item("File permissions", "World-writable file", "High",
                        "Any local user may be able to modify this file. Check whether a privileged process uses it.",
                        f"{p} | mode={oct(stat.S_IMODE(x.st_mode))}",
                        "Remove unnecessary world-write permission and enforce least-privilege ownership."))
                    if len(out) >= 200: return out
    return out

def scan_sensitive(root):
    out = []
    for raw, level in (("/etc/passwd", "Medium"), ("/etc/shadow", "High"), ("/etc/sudoers", "High")):
        p = root / raw.lstrip("/"); x = st(p)
        if x:
            mode = stat.S_IMODE(x.st_mode)
            if mode & 0o022 or (raw != "/etc/passwd" and mode & 0o007):
                out.append(item("Sensitive permissions", "Sensitive file has permissive mode", level,
                    f"Observed mode {oct(mode)}; review against distribution defaults.", str(p),
                    "Review file owner and permissions against secure distribution defaults."))
    return out

def scan_sudo():
    output = cmd(["sudo", "-n", "-l"], 5).strip()
    if not output:
        return [item("Sudo", "Sudo rules not readable", "Info",
            "Non-interactive sudo listing returned no output; this does not prove a misconfiguration.",
            "sudo -n -l", "Review sudo policy with an authorized administrator.")]
    rows = []
    for line in output.splitlines():
        if "NOPASSWD:" in line:
            rows.append(item("Sudo", "NOPASSWD sudo rule detected", "High",
                "Passwordless sudo may be legitimate, but commands and arguments must be narrowly scoped.",
                line.strip(), "Review command scope, arguments, ownership and administrative logging."))
    if not rows:
        rows.append(item("Sudo", "Sudo policy enumerated", "Info",
            "Sudo output was available; this basic check did not identify a NOPASSWD marker.",
            output[:1000], "Manually review all allowed commands and least-privilege scope."))
    return rows

def scan_cron(root):
    out = []
    for raw in ("/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
                "/etc/cron.weekly", "/etc/cron.monthly"):
        p = root / raw.lstrip("/")
        paths = [p] if p.is_file() else list(p.glob("*")) if p.is_dir() else []
        for f in paths:
            x = st(f)
            if not x or not stat.S_ISREG(x.st_mode): continue
            if x.st_mode & stat.S_IWOTH:
                out.append(item("Cron", "World-writable cron file", "High",
                    "Cron configuration is writable by all local users.", str(f),
                    "Restrict write access and verify ownership."))
            try: lines = f.read_text(errors="replace").splitlines()
            except OSError: continue
            for line in lines:
                s = line.strip()
                if s and not s.startswith("#") and re.search(r"\broot\b", s):
                    out.append(item("Cron", "Root cron entry found", "Info",
                        "A cron line appears to use a root context; this is an audit lead, not proof of a vulnerability.",
                        f"{f}: {s[:250]}",
                        "Verify referenced scripts and parent directories are writable only by trusted administrators."))
    return out[:100]

def scan_systemd(root):
    out = []
    for d in (root/"etc/systemd/system", root/"lib/systemd/system", root/"usr/lib/systemd/system"):
        if not d.is_dir(): continue
        for f in list(d.glob("*.service"))[:250]:
            try: lines = f.read_text(errors="replace").splitlines()
            except OSError: continue
            execs = [s.strip() for s in lines if s.strip().startswith("ExecStart=")]
            users = [s.strip() for s in lines if s.strip().startswith("User=")]
            if execs and not users:
                out.append(item("Systemd", "Service has no explicit User= directive", "Info",
                    "A service without User= may run as root depending on service type and defaults. Confirm effective identity.",
                    f"{f}: {execs[0][:250]}",
                    "Check effective service identity and use a dedicated unprivileged account where possible."))
            for line in execs:
                m = re.search(r"ExecStart=(?:-)?([^\s;]+)", line)
                if m and m.group(1).startswith("/"):
                    exe = Path(m.group(1)); x = st(exe)
                    if x and x.st_mode & stat.S_IWOTH:
                        out.append(item("Systemd", "Service executable is world-writable", "Critical",
                            "A service executable appears writable by all local users.",
                            f"{f}: {exe}", "Restrict write access immediately and investigate unauthorized changes."))
    return out[:150]

def scan_caps(root):
    tool = shutil.which("getcap")
    if not tool:
        return [item("Capabilities", "getcap utility unavailable", "Info",
            "getcap is not installed or not in PATH.", "getcap -r /",
            "Install libcap2-bin on Kali if capability enumeration is required.")]
    output = cmd([tool, "-r", str(root)], 25)
    rows = [item("Capabilities", "File capability found", "Medium",
                 "File capabilities grant selected privileges without the traditional SUID bit; review each entry.",
                 line, "Confirm the capability is required and limit it to the smallest necessary executable.")
            for line in output.splitlines() if line.strip()][:100]
    return rows or [item("Capabilities", "No capability entries returned", "Info",
        "No entries returned, or access was restricted.", "getcap -r /",
        "Re-run with appropriate authorization if full coverage is required.")]

def scan(root="/"):
    r = Path(root).resolve()
    rows = scan_sensitive(r) + scan_suid(r) + scan_writable(r) + scan_sudo() + scan_cron(r) + scan_systemd(r) + scan_caps(r)
    return dict(tool="LPAT", version=VERSION, system=system_info(), summary=score(rows),
                total_findings=len(rows), findings=rows,
                notice="Read-only audit. Findings require human validation; no exploitation is performed.")

def save_reports(data, directory):
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    jp, hp = directory/f"lpat-{stamp}.json", directory/f"lpat-{stamp}.html"
    jp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    body = "".join("<tr>" + "".join("<td>"+html.escape(str(row[k]))+"</td>" for k in
        ("severity","check","title","detail","evidence","recommendation")) + "</tr>" for row in data["findings"])
    summary = "".join(f"<li>{k}: {v}</li>" for k,v in data["summary"].items())
    page = ("<!doctype html><meta charset=utf-8><title>LPAT Report</title>"
      "<style>body{font:15px system-ui;background:#101720;color:#edf3fa;margin:30px}"
      "table{border-collapse:collapse;width:100%}td,th{border:1px solid #465568;padding:8px;vertical-align:top}"
      "th{background:#263648}</style><h1>LPAT Security Audit Report</h1>"
      "<p>Read-only audit; validate findings before remediation.</p><h2>Summary</h2><ul>"+summary+
      "</ul><h2>Findings</h2><table><tr><th>Severity</th><th>Check</th><th>Finding</th>"
      "<th>Detail</th><th>Evidence</th><th>Recommendation</th></tr>"+body+"</table>")
    hp.write_text(page, encoding="utf-8")
    return jp, hp

DASH = """<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>
<title>LPAT Linux Security Auditor</title><style>
*{box-sizing:border-box}body{margin:0;background:#0b1119;color:#e8eef6;font:15px system-ui}
header{padding:22px 5vw;border-bottom:1px solid #29394a;display:flex;justify-content:space-between;align-items:center}
h1{color:#76dfc2;margin:0;font-size:23px}.muted{color:#9aabba}.wrap{max-width:1200px;margin:28px auto;padding:0 20px}
button{background:#76dfc2;color:#07130f;border:0;padding:12px 18px;border-radius:8px;font-weight:bold;cursor:pointer}
.cards{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:22px 0}
.card,.panel{background:#141f2b;border:1px solid #29394a;border-radius:12px;padding:17px}.num{font-size:28px;font-weight:750;margin-top:6px}
.panel{margin:18px 0}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:11px;border-bottom:1px solid #29394a;vertical-align:top}
th{color:#9aabba}.Critical{color:#ff7777}.High{color:#ffb36b}.Medium{color:#f5d879}.Low{color:#82c5ff}.Info{color:#9eb1c8}
@media(max-width:700px){.cards{grid-template-columns:repeat(2,1fr)}header{gap:12px;align-items:flex-start;flex-direction:column}}
</style></head><body><header><div><h1>LPAT / Linux Security Auditor</h1><div class=muted>Read-only privilege escalation misconfiguration audit</div></div>
<button id=scan>Run security scan</button></header><main class=wrap><p id=status class=muted>Ready. Run a scan on this machine.</p>
<section class=cards><div class=card>Critical<div class=num id=Critical>—</div></div><div class=card>High<div class=num id=High>—</div></div>
<div class=card>Medium<div class=num id=Medium>—</div></div><div class=card>Low<div class=num id=Low>—</div></div><div class=card>Info<div class=num id=Info>—</div></div></section>
<section class=panel><h2>System</h2><div id=system class=muted>No scan data yet.</div></section>
<section class=panel><h2>Findings</h2><div style='overflow:auto'><table><thead><tr><th>Severity</th><th>Check</th><th>Finding / evidence</th><th>Recommendation</th></tr></thead>
<tbody id=findings><tr><td colspan=4>Run a scan to view findings.</td></tr></tbody></table></div></section>
<p class=muted>LPAT v1.0 · Findings are audit leads, not confirmed vulnerabilities.</p></main>
<script>const el=id=>document.getElementById(id);el('scan').onclick=async()=>{el('scan').disabled=true;el('status').textContent='Scanning…';
try{let res=await fetch('/api/scan',{method:'POST'});if(!res.ok)throw Error(res.statusText);let d=await res.json();
for(let k of ['Critical','High','Medium','Low','Info'])el(k).textContent=d.summary[k]||0;
el('system').textContent=`Host: ${d.system.hostname} · User: ${d.system.user} (UID ${d.system.uid}) · Kernel: ${d.system.kernel} · Root: ${d.system.is_root}`;
el('findings').replaceChildren();for(let f of d.findings){let tr=document.createElement('tr');
for(let v of [f.severity,f.check,f.title+'\\n'+f.detail+'\\nEvidence: '+f.evidence,f.recommendation]){let td=document.createElement('td');td.textContent=v;tr.append(td)}
tr.firstChild.className=f.severity;el('findings').append(tr)}el('status').textContent=`Scan complete · ${d.total_findings} findings · ${d.system.scan_time}`;
}catch(e){el('status').textContent='Scan failed: '+e.message}finally{el('scan').disabled=false}};</script></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in ("/", "/index.html"): self.send_error(404); return
        b = DASH.encode(); self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8")
        self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        if self.path != "/api/scan": self.send_error(404); return
        b = json.dumps(scan("/")).encode(); self.send_response(200); self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, fmt, *args): print("[LPAT] "+(fmt % args))

def main():
    ap=argparse.ArgumentParser(description="LPAT read-only Linux security auditor")
    ap.add_argument("--scan",action="store_true",help="run terminal scan")
    ap.add_argument("--serve",action="store_true",help="start localhost dashboard")
    ap.add_argument("--root",default="/",help="filesystem root to audit")
    ap.add_argument("--output",default="reports",help="report directory")
    ap.add_argument("--host",default="127.0.0.1")
    ap.add_argument("--port",type=int,default=8080)
    a=ap.parse_args()
    if a.serve:
        if a.host not in ("127.0.0.1","localhost","::1"):
            print("Safety: dashboard is restricted to localhost."); sys.exit(2)
        server=ThreadingHTTPServer((a.host,a.port),Handler)
        print(f"LPAT dashboard: http://127.0.0.1:{a.port} (Ctrl+C to stop)")
        try: server.serve_forever()
        except KeyboardInterrupt: print("\\nStopping LPAT.")
        finally: server.server_close()
    else:
        d=scan(a.root); print(f"LPAT v{VERSION} | {d['system']['hostname']} | user={d['system']['user']}")
        print(f"Findings: {d['total_findings']} | "+", ".join(f"{k}: {v}" for k,v in d["summary"].items()))
        for f in d["findings"]:
            print(f"\\n[{f['severity']}] {f['check']}: {f['title']}\\nEvidence: {f['evidence']}\\nFix: {f['recommendation']}")
        jp,hp=save_reports(d,Path(a.output)); print(f"\\nReports saved: {jp} and {hp}")
if __name__=="__main__": main()
