#!/usr/bin/env python3
"""log-sleuth: summarize error spikes / failed SSH logins from Linux logs.
Usage:
  python3 log_sleuth.py --auth /var/log/auth.log
  python3 log_sleuth.py --file /var/log/syslog --pattern "error|failed"
  python3 log_sleuth.py --demo
"""
import argparse, collections, gzip, json, re, sys
from pathlib import Path

def open_maybe_gzip(path):
    p = Path(path)
    return gzip.open(p, "rt", errors="ignore") if p.suffix == ".gz" else p.open("r", errors="ignore")

def top_lines(lines, pattern, limit=10):
    rx = re.compile(pattern, re.I)
    hits = [l.rstrip() for l in lines if rx.search(l)]
    counts = collections.Counter()
    for h in hits:
        # normalize: drop leading timestamp-ish token for grouping
        key = re.sub(r"^[A-Z][a-z]{2}\s+\d+\s[\d:]+\s+\S+\s+\S+:\s*", "", h)
        key = re.sub(r"\d+", "<N>", key)[:160]
        counts[key] += 1
    return hits, counts.most_common(limit)

def failed_ssh(lines, limit=10):
    rx = re.compile(r"Failed password.*for (invalid user )?(\S+) from (\S+)")
    users, ips = collections.Counter(), collections.Counter()
    total = 0
    for l in lines:
        m = rx.search(l)
        if m:
            total += 1
            users[m.group(2)] += 1
            ips[m.group(3)] += 1
    return total, users.most_common(limit), ips.most_common(limit)

def analyze(path, pattern):
    with open_maybe_gzip(path) as f:
        lines = f.readlines()
    hits, top = top_lines(lines, pattern)
    ssh_total, ssh_users, ssh_ips = failed_ssh(lines)
    return {"file": str(path), "lines": len(lines), "matches": len(hits),
            "top_patterns": top, "failed_ssh": {"total": ssh_total, "users": ssh_users, "ips": ssh_ips}}

def render(r):
    out = [f"== log-sleuth: {r['file']} ==", f"lines: {r['lines']}  matches: {r['matches']}"]
    out.append("-- top patterns --")
    for pat, n in r["top_patterns"][:10]: out.append(f"{n:>5}  {pat}")
    fs = r["failed_ssh"]
    if fs["total"]:
        out.append(f"-- failed ssh: {fs['total']} --")
        out.append("users: " + ", ".join(f"{u}({n})" for u, n in fs["users"]))
        out.append("ips:   " + ", ".join(f"{i}({n})" for i, n in fs["ips"]))
    return "\n".join(out)

DEMO_AUTH = """Jan 10 10:01:01 srv sshd[100]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2
Jan 10 10:01:02 srv sshd[101]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2
Jan 10 10:01:03 srv sshd[102]: Failed password for root from 5.6.7.8 port 22 ssh2
Jan 10 10:01:04 srv sshd[103]: Accepted password for ubuntu from 10.0.0.1 port 22 ssh2
Jan 10 10:01:05 srv app[200]: ERROR connection refused to db:5432
Jan 10 10:01:06 srv app[200]: ERROR connection refused to db:5432
""".splitlines(True)

def demo():
    # self-check: analyzer finds the patterns it claims to find
    hits, top = top_lines(DEMO_AUTH, "error|failed")
    assert len(hits) == 5, hits
    total, users, ips = failed_ssh(DEMO_AUTH)
    assert total == 3
    assert users[0] == ("admin", 2)
    assert ips[0] == ("1.2.3.4", 2)
    r = {"file": "demo", "lines": len(DEMO_AUTH), "matches": len(hits), "top_patterns": top,
         "failed_ssh": {"total": total, "users": users, "ips": ips}}
    print(render(r))
    print("self-test: PASS")

def main():
    ap = argparse.ArgumentParser(description="Summarize log errors and failed SSH attempts.")
    ap.add_argument("--file", "--auth", dest="file", help="log file to read (supports .gz)")
    ap.add_argument("--pattern", default="error|fail|critical", help="regex to match (default: error|fail|critical)")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--demo", action="store_true", help="run built-in self-test/demo")
    args = ap.parse_args()
    if args.demo: return demo()
    if not args.file: ap.error("--file is required (or use --demo)")
    r = analyze(args.file, args.pattern)
    print(json.dumps(r, indent=2) if args.json else render(r))

if __name__ == "__main__": main()
