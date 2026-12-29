# Vulnerable OSS app for the controlled scenario

**Choice: OWASP Juice Shop** — a deliberately vulnerable open-source web application (MIT licence,
`bkimminich/juice-shop`). It is a real OSS app with documented vulnerability classes (SQL injection
login bypass, broken access control, etc.) and ships as a single container that fits a 2 GiB OCI
machine. It is used as the victim application in the controlled scenario; the compromise itself is
simulated by `scenario/harness/compromise.sh` (benign beacon + benign cron fixture + bash-history
ground truth), not by a weaponized exploit.

## Pin before claiming (Gate F)

The image tag/digest is **not pinned in this scaffold** — pin it on the boxd host at Gate F and record
the exact digest in `scenario/ground_truth.json` and in the case ledger:

```bash
docker pull bkimminich/juice-shop:<pinned-tag>
docker inspect --format='{{index .RepoDigests 0}}' bkimminich/juice-shop:<pinned-tag>
# -> bkimminich/juice-shop@sha256:<digest>   (record this exact string)
```

`TODO(evidence)`: exact tag + digest + image size, measured on the boxd host.

## Why not a synthetic Python "attacker with a marker string"

HOME-122 P0-9: judges reward real runs and discount demo-ware. A real vulnerable OSS app plus a
compiled benign beacon, persistence fixture, mock C2, YARA rule and ground-truth table is a stronger
and more honest controlled scenario than a toy script. The beacon is compiled C (not a shell string)
so the memory image contains a real process, real sockets and real strings for Volatility 3 + YARA.

## Fallback

If Juice Shop does not fit the 2 GiB / disk budget or its image cannot be pulled on the boxd host,
fall back to **DVWA** (`vulnerables/web-dvwa`, pinned by digest) or another deliberately vulnerable
OSS app. Record the swap and the digest in `ground_truth.json` and the ledger; do not claim Juice
Shop if a different app was used.
