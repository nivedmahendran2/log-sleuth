# log-sleuth

A small Python CLI to skim through Linux/app logs and pull out the stuff that usually matters during an incident: error spikes and failed SSH attempts.

I got tired of grepping the same patterns by hand, so this just groups them and prints a short summary.

## What it does
- matches lines by regex (`error|fail|critical` by default) and shows top repeated patterns
- summarizes failed SSH logins by user and source IP
- reads plain or `.gz` logs
- outputs text or JSON

## Usage
```bash
# check auth log for failed SSH
python3 log_sleuth.py --file /var/log/auth.log

# scan syslog for errors
python3 log_sleuth.py --file /var/log/syslog --pattern "error|fail|critical"

# json output
python3 log_sleuth.py --file samples/auth.log --json
```

## Demo / self-test
No dependencies, just stdlib:
```bash
python3 log_sleuth.py --demo
```
The demo runs a small built-in check against sample lines and prints a summary.

## Sample
See `samples/auth.log` for a tiny example.

## Notes
- grouping is intentionally simple (numbers normalized) so similar lines collapse
- next: time-window filter, nginx 5xx summary

## Sample output (from `--demo`)

```
== log-sleuth: demo ==
lines: 6  matches: 5
-- top patterns --
    2  Failed password for invalid user admin from <N>.<N>.<N>.<N> port <N> ssh<N>
    2  ERROR connection refused to db:<N>
    1  Failed password for root from <N>.<N>.<N>.<N> port <N> ssh<N>
-- failed ssh: 3 --
users: admin(2), root(1)
ips:   1.2.3.4(2), 5.6.7.8(1)
self-test: PASS
```
