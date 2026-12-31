# LPAT — Linux Privilege Escalation Automation Toolkit

**Version:** 1.0.0 | **Platform:** Kali Linux / Debian Linux | **Language:** Python 3 | **Interface:** CLI + local Web Dashboard

LPAT is a read-only Linux security auditing toolkit for systems you own or are explicitly authorized to assess. It identifies configuration conditions worth reviewing during privilege-escalation risk assessments.

## Features
- System and kernel information
- SUID/SGID discovery
- World-writable files in selected sensitive directories
- `/etc/passwd`, `/etc/shadow`, and `/etc/sudoers` permission review
- Non-interactive sudo policy enumeration
- System cron configuration review
- Basic systemd unit review
- File capability enumeration (`getcap`)
- Severity-tagged findings with remediation guidance
- JSON and HTML report export
- Localhost-only dashboard

## Safety and limitations
LPAT does **not** exploit vulnerabilities, attempt to obtain root, modify permissions, change services, create persistence, or execute discovered commands. Findings are audit leads, not proof of exploitability. The scanner skips virtual filesystems (`/proc`, `/sys`, `/dev`, `/run`, `/snap`). Writable-file scanning is scoped to selected directories. Kernel version is collected, but automatic CVE matching is not implemented in v1.0. SUID results may include legitimate system binaries.

## Install on Kali
```bash
sudo apt update
sudo apt install -y python3 git libcap2-bin
git clone https://github.com/YOUR-USERNAME/LPAT-Linux-Privilege-Escalation-Toolkit.git
cd LPAT-Linux-Privilege-Escalation-Toolkit
```
No pip packages are required; Python standard library only.

## Run CLI
```bash
python3 lpat.py --scan
```
JSON and HTML reports are saved in `reports/`. For broader visibility, an authorized administrator may run `sudo python3 lpat.py --scan`. Start as a normal user first.

## Run dashboard
```bash
python3 lpat.py --serve
```
Open http://127.0.0.1:8080 and click **Run security scan**. The dashboard binds to localhost only and should not be exposed publicly.

## Tests
```bash
python3 -m unittest discover -s tests -v
```

## Project structure
```text
LPAT-Linux-Privilege-Escalation-Toolkit/
├── lpat.py
├── README.md
├── LICENSE
├── requirements.txt
├── .gitignore
├── dashboard/README.md
├── reports/.gitkeep
└── tests/test_lpat.py
```

## Screenshots for your project report
Capture genuine screenshots of: (1) CLI scan, (2) dashboard before scan, (3) dashboard after scan, (4) generated HTML report, and (5) passing test output. Do not fabricate output.

## GitHub upload
Create a public repository named `LPAT-Linux-Privilege-Escalation-Toolkit`, then run:
```bash
git init
git add .
git commit -m "Initial release: LPAT Linux security auditor"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/LPAT-Linux-Privilege-Escalation-Toolkit.git
git push -u origin main
```
Replace `shakib khan` with your GitHub username.

## Author shakib khan
Add your name, GitHub profile, and project date before submission.
