# log-sleuth

CLI that scans Linux/application logs and prints a short incident summary (what spiked, when, top patterns).

## What it does
- Finds error spikes, HTTP 5xx bursts, and failed SSH login patterns to speed root-cause analysis.

## Tech stack
- Python (stdlib: argparse, re, collections, gzip)
- Works on plain or .gz rotated logs

## Key features
- Time-window filter and top-N error patterns
- Failed-SSH summary by IP/user (`/var/log/auth.log`)
- Outputs text or JSON; includes sample logs for demo

## Quick start
```bash
python3 log_sleuth.py --auth /var/log/auth.log
python3 log_sleuth.py --nginx access.log --window 15m --json
```

## README outline / next
- [ ] add `log_sleuth.py` + sample logs
- [ ] example incident summary output
- [ ] notes on extending patterns

## Resume bullet
Wrote a Python log-analysis CLI to surface error spikes and failed-SSH patterns from Linux logs, speeding root-cause analysis during incidents.
