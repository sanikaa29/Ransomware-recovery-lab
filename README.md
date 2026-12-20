<h1 align="center">Ransomware Recovery Lab</h1>

<p align="center"><b>Ransomware hits a database and the attacker steals the backup admin keys. The backups survive anyway, and the recovery is measured, not assumed.</b></p>

<p align="center">Runs on a laptop with Docker and Python · no accounts, no cloud bill · one command, about two minutes</p>

<p align="center"><img src="docs/img/timeline.png" alt="Recovery timeline from one run" width="720"></p>

> **This is a simulation.** The "ransomware" is a script that encrypts four columns in one local
> demo database, behind a safety guard (see [Safety](#safety)). It is not malware and it is not a
> test of any vendor's product.

## Why I built this

Ransomware crews have learned that encrypting production data isn't enough: if the victim can
restore from backup, nobody pays. So the modern playbook is to find the backups first and destroy
them, usually with admin credentials stolen along the way.

The standard answer is **immutable backups**, and I wanted to see that answer hold up for myself
rather than take it on faith. Can an attacker with full admin rights on the backup vault really not
delete anything? How do you avoid restoring a backup that was taken *after* the data was already
encrypted? And once you're back up, how do you prove the data is actually good?

So I built a small shop database, attacked it, attacked its backups, and measured the recovery.

## What happens in the demo

1. **A fake shop is running.** A simulated app writes about one order a second into Postgres.
2. **Backups are taken every 15 seconds** while the app keeps writing. Each one is a consistent
   snapshot with a manifest (SHA-256, row counts, per-table checksums and a health verdict), and
   it's uploaded to an S3 vault with **Object Lock in COMPLIANCE mode**.
3. **The attack.** The "ransomware" encrypts customer emails, phones, addresses and order notes
   in one transaction and leaves a ransom note table. Then, using stolen vault admin credentials,
   it tries six different ways to destroy the backups.
4. **Detection.** A health check runs every 5 seconds and raises an incident the first time the
   database looks wrong.
5. **Recovery.** The restore picks the newest backup it can trust, skipping the **poisoned
   backup** (a perfectly valid backup of already-encrypted data), restores it into a separate
   clean-room database and verifies it against its manifest.
6. **The report.** Every run writes `RESULTS.md` and a timeline chart with the real numbers:
   RPO, RTO, orders lost, detection delay and total downtime.

## Results

From one run of `make setup && make demo` on a fresh checkout on my MacBook Air (12 Nov 2026,
backups every 15 s, retention 10 minutes). Your numbers will differ; `RESULTS.md` is regenerated
on every run.

| Metric | This run | What it means |
|---|---|---|
| RPO | 11.0 s | attack start minus the restored backup's snapshot time |
| Orders lost | 11 | orders that existed at attack start but not in the restored database |
| Detection delay | 2.6 s | attack start until the health check flagged it |
| Restore time | 0.5 s | restore start until verification passed |
| RTO | 0.7 s | detection until a verified restore |
| Total downtime | 3.2 s | attack start until a verified restore |

**And the vault: 6 of 6 locked backups survived.** Deleting locked versions, shortening retention
and suspending versioning were all refused. Deleting without a version id only added a delete
marker, and overwriting only added a new version; the locked originals were untouched both times.

These numbers come from a tiny dataset on one laptop, so read them as a proof of the process,
not a benchmark. [Limitations](#limitations) has the honest version.

## Architecture

```mermaid
flowchart LR
  app["app-sim<br/>about 1 order per second"] --> pg[("postgres<br/>shopdb :5432")]
  pg -- "pg_dump of one snapshot<br/>plus manifest" --> bk["lab backup"]
  bk -- "upload, COMPLIANCE-locked" --> vault[("vault: SeaweedFS S3<br/>Object Lock :8333")]
  atk["lab attack<br/>simulated ransomware"] -- "encrypts rows" --> pg
  atk -. "delete, shorten, suspend:<br/>blocked" .-> vault
  det["lab detect<br/>health check every 5 s"] --> pg
  vault -- "newest clean backup" --> rs["lab restore"]
  rs -- "pg_restore, then verify" --> pgr[("postgres_restore<br/>shopdb_restored :5433")]
```

Everything runs in Docker and listens on `127.0.0.1` only.

## Tech stack

| Layer | Choice |
|---|---|
| Database | PostgreSQL 16: one production server and a separate clean-room server for restores |
| Backup vault | [SeaweedFS](https://github.com/seaweedfs/seaweedfs) 4.53 as an S3-compatible store, versioning on, Object Lock in COMPLIANCE mode (image pinned so results are repeatable) |
| Lab tooling | Python 3.11+, a `lab` CLI built with Typer and Rich |
| S3 client | boto3 |
| Database client | psycopg 3, with `pg_dump` / `pg_restore` |
| Attack simulation | `cryptography` for the column encryption, Faker for the shop data |
| Reporting | matplotlib for the timeline chart, generated Markdown for `RESULTS.md` |
| Testing | pytest with moto (mocked S3) for unit tests, plus integration tests against the real stack; Ruff for linting |

## How it works

**1. Backups the attacker can't delete.** Every backup and its manifest are uploaded with a
per-object COMPLIANCE retention date. In COMPLIANCE mode the lock belongs to the object, not to a
user, so not even an admin can delete a locked version or shorten its lock until the date passes.
Before the demo runs, `lab lockcheck` proves this on the real vault: it tries to delete a locked
version, shorten its retention and suspend versioning, and the demo refuses to start if any of
those succeed.

**2. Consistent snapshots while the app keeps writing.** Backups use `pg_dump` against a single
snapshot, so a backup never contains half of a transaction even though orders keep arriving. Each
manifest records a SHA-256 of the dump, row counts and per-table checksums, and the backup is
tagged `health=clean` or `health=suspect` at the time it's taken.

**3. Catching the poisoned backup.** The nastiest part of ransomware recovery is that the first
backup taken after the attack is a perfectly valid backup of encrypted data. Restoring it would
"succeed" and change nothing. Health checks catch it with three simple rules: emails must still
look like emails, the ransom note table must not exist, and row counts must not drop sharply
against a baseline. Suspect backups are skipped.

**4. Verified restore, with fallback.** `lab restore` picks the newest trustworthy backup, checks
its hash, restores it into the separate `postgres_restore` server, and then verifies the row
counts and per-table checksums against the manifest. If verification fails, it falls back to the
next older backup.

**5. Measured, not claimed.** Every step writes to a timeline, and `lab report` turns it into
`RESULTS.md` and the chart above, including the six vault attacks and the result of each one.

## Run it locally

**You'll need:** Docker (running) and Python 3.11 or newer.

```bash
git clone https://github.com/sanikaa29/Ransomware-recovery-lab.git
cd Ransomware-recovery-lab
make setup     # virtualenv, pinned dependencies, random local credentials in .env
make demo      # the full story: backups, attack, detection, restore, report
```

The first run downloads the container images; after that the demo takes about two minutes.
Results land in `RESULTS.md` and `docs/img/timeline.png`.

| Command | What it does |
|---|---|
| `make test` | Unit tests |
| `make test-integration` | Integration tests against the running stack (needs `make up`) |
| `make lint` | Ruff |
| `make reset` | Removes all containers and data, including the vault |

Want to run the steps one at a time (`lab backup`, `lab attack`, `lab detect`, `lab restore`,
`lab report`)? [RUNBOOK.md](RUNBOOK.md) walks through each one.

## Limitations

- **Tiny data.** About 205,000 rows and roughly 2 MB, so the restore time says nothing about a
  production database.
- **RTO leaves out people.** The demo starts the restore automatically. A real team adds reaction
  and approval time; `RESULTS.md` shows that response gap separately.
- **RPO is one sample**, bounded by the backup interval (15 s in the demo, 60 s by default).
- **One machine.** The vault, the database and the credentials all live on one laptop, and anyone
  who controls the machine can delete the Docker volume; no S3 lock stops that. A real deployment
  keeps the vault in a separate account or location. More in
  [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
- **Locks expire.** Retention is 10 minutes so the lab cleans up after itself; after that,
  deletion is allowed by design.
- **The backup writer is a bucket admin**, because SeaweedFS 4.53 wouldn't accept locked uploads
  from any narrower identity I tested. The experiments and trade-offs are in
  [docs/DECISIONS.md](docs/DECISIONS.md).
- **The health rules are narrow.** They catch this lab's attack; subtler corruption would get past
  them.
- **The attacker is simple.** It only touches rows in one database: no spreading, persistence,
  file encryption or network activity.
- **Vendors differ.** The Object Lock results hold for the SeaweedFS version I tested.
  `lab lockcheck` exists so the same checks can be rerun against any other S3 backend.

## Safety

`lab attack` refuses to run unless **all** of these are true: `LAB_MODE=true` in `.env`, the
database host is `localhost` or `127.0.0.1`, the database name is exactly `shopdb`, and you typed
`ATTACK` (or passed `--yes`). After connecting, it asks the server for its database name again and
aborts unless it's `shopdb`. Unit tests check that it refuses a wrong host and a wrong database
name.

`.env` is created locally with random credentials and is never committed. The attacker's
encryption key goes to `.lab/attacker.key`, which git also ignores.

## Documentation

| File | For |
|---|---|
| [RUNBOOK.md](RUNBOOK.md) | Running each step and fixing common problems |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | What is and isn't protected |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Design decisions, backed by experiments on the real vault |

## About me

I'm **Sanika Ajgaonkar**. I designed and built this lab end to end, from the attack and the vault
setup to the restore logic and the report, and I'd love to hear what you think.

- LinkedIn: [linkedin.com/in/sanikaa29](https://www.linkedin.com/in/sanikaa29/)
- Portfolio: [sanikaajgaonkar.vercel.app](https://sanikaajgaonkar.vercel.app/)

## License

[MIT](LICENSE)
