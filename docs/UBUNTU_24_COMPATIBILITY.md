# Ubuntu LTS Compatibility Guide (24.04 / 26.04)

## Overview

ExSIEM supports two Ubuntu releases: **24.04 LTS**, the long-standing, fully tested baseline, and **26.04 LTS**, added deliberately after its PostgreSQL 18 was exercised against the schema (see [What was verified on 26.04](#what-was-verified-on-2604) — including what was *not*). This guide outlines the specific compatibility measures and optimizations implemented.

## Compatibility Features

### System Requirements
> These values mirror the canonical installer, [`install.sh`](../install.sh). Its `check_ubuntu()`
> gate **accepts Ubuntu 24.04 LTS and 26.04 LTS, and nothing else** (22.04 and earlier, and every interim
> release, are rejected — TimescaleDB / glibc / Node version mismatches), and its Node.js APT repo is pinned to **`node_22.x`**. If this table ever
> disagrees with the installer, the installer wins.

- **Supported Versions**: Ubuntu 24.04 LTS and 26.04 LTS, any point release (64-bit x86_64 or ARM64)
- **Fully Tested On**: Ubuntu 24.04.3 LTS
- **26.04 LTS Status**: installer gate, schema push, SQL migrations, the fresh-database smoke test and a server boot verified against PostgreSQL 18.3 from the 26.04 archive; a full `install.sh` run on a booted 26.04 host is not yet on record — see below
- **Minimum Hardware**: 4GB RAM, 20GB storage
- **Recommended Hardware**: 8GB RAM, 50GB+ storage

### Updated Dependencies

#### Node.js
- **Version**: Node.js 22 (pinned via NodeSource `node_22.x`)
- **Reason**: Current baseline the installer provisions and the compiled server bundle is verified on
- **Installation**: Uses a signed NodeSource APT keyring for consistent, verifiable deployment

#### Docker
- **Version**: Latest Docker CE with Ubuntu 24.04 support
- **Repository**: Official Docker APT repository with Ubuntu 24.04 sources

#### PostgreSQL
- **Version**: Uses the release's default PostgreSQL packages — 16 on 24.04, 18 on 26.04
- **Compatibility**: Full compatibility with systemd services

### Installation Scripts

#### Automatic Detection
The installation scripts automatically detect Ubuntu 24.04.x versions and display optimized installation messages:

```bash
Ubuntu 24.04.3 detected - Fully supported and tested!
```

#### Updated Package Sources
- Node.js 22 from NodeSource (signed `node_22.x` keyring)
- Docker from official Docker repository
- PostgreSQL from the Ubuntu release's own packages (16 on 24.04, 18 on 26.04)

## Deployment Methods

### 1. Quick Deploy Script
```bash
# Download and run the installer (install.sh is the canonical installer)
curl -fsSL https://raw.githubusercontent.com/Arkus626/ExSIEM-fixed/main/install.sh | sudo bash -s -- --tls-self-signed
```

### 2. Ubuntu Install Script
```bash
# Direct Ubuntu installation script (lives at the repo root, not deploy/)
curl -fsSL https://raw.githubusercontent.com/Arkus626/ExSIEM-fixed/main/install.sh | sudo bash -s -- --tls-self-signed
```

### 3. Docker Deployment
```bash
# Docker containers optimized for Ubuntu 24.04
docker compose -f deploy/docker-compose.yml up -d
```

## Verification Steps

After installation, verify Ubuntu 24.04.3 LTS compatibility:

### 1. System Check
```bash
lsb_release -a
# Should show Ubuntu 24.04.3 LTS
```

### 2. Service Status
```bash
sudo systemctl status exsiem
sudo systemctl status postgresql
sudo systemctl status nginx
```

### 3. Application Health
```bash
curl http://localhost:5000/api/health
```

## Troubleshooting

### Common Ubuntu 24.04 Issues

#### Package Conflicts
If you encounter package conflicts:
```bash
sudo apt update
sudo apt upgrade -y
sudo apt autoremove
```

#### Node.js Issues
If Node.js installation fails:
```bash
# Clean previous installations
sudo apt remove nodejs npm
# Run the installation script again
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt install -y nodejs
```

#### Docker Issues
If Docker installation fails:
```bash
# Remove old Docker installations
sudo apt remove docker docker-engine docker.io containerd runc
# Run the Docker installation section of the script again
```

## Performance Optimizations

### Ubuntu 24.04 Specific
- **Systemd**: Full compatibility with Ubuntu 24.04 systemd services
- **AppArmor**: Compatible with Ubuntu 24.04 security policies
- **Networking**: Optimized for Ubuntu 24.04 network stack
- **File System**: Compatible with Ubuntu 24.04 default ext4 configuration

### Resource Management
- **Memory**: Optimized for Ubuntu 24.04 memory management
- **CPU**: Compatible with Ubuntu 24.04 scheduler improvements
- **Disk I/O**: Leverages Ubuntu 24.04 I/O performance enhancements

## Migration from Older Ubuntu Versions

### From Ubuntu 20.04/22.04

Those releases are not supported and the installer rejects them, so this is a
host upgrade rather than an in-place option:

1. **Backup** your current installation
2. **Upgrade** the host to Ubuntu 24.04 LTS or 26.04 LTS — ExSIEM will not install until you have
3. **Run** the update script: `sudo exsiem-update`
4. **Verify** all services are running correctly

### Database Migration
The PostgreSQL database is fully compatible across Ubuntu versions. No special migration steps required.

## Support Matrix

| Ubuntu Version | Support Level | Testing Status |
|---------------|---------------|----------------|
| 20.04 LTS     | **Rejected by the installer** | n/a |
| 22.04 LTS     | **Rejected by the installer** | n/a |
| 24.04 LTS     | Full Support  | **Fully Tested** |
| 24.04.1       | Full Support  | Tested         |
| 24.04.2       | Full Support  | Tested         |
| 24.04.3 LTS   | **Optimized** | **Fully Tested** |
| 24.10 / 25.04 / 25.10 / 26.10 | **Rejected by the installer** (interim releases) | n/a |
| 26.04 LTS     | Full Support  | Installer gate + PostgreSQL 18 schema push, migrations, fresh-DB smoke and server boot verified; full `install.sh` run on a booted host pending |

`install.sh`'s `check_ubuntu` is the single source of truth and it accepts
**24.04 LTS and 26.04 LTS, and nothing else** — an explicit list, not a floor. This table once said "Full Support / Tested" for 20.04 and 22.04
while the installer exited on both — an operator reading it would have provisioned
a host the install refuses. TimescaleDB, glibc and the Node 22 packages are the
reason; `EXSIEM_ALLOW_UNSUPPORTED_OS=1` exists for CI images and is not a
supported production path.

## What was verified on 26.04

Ubuntu 26.04 LTS (Resolute Raccoon) was opted into `check_ubuntu` after the
following were exercised in a minimal 26.04 environment built from the 26.04
archive itself (`debootstrap resolute`), with the results recorded here so the
support claim is only as wide as the evidence:

| Item | 26.04 ships | Result |
|---|---|---|
| `/etc/os-release` | `ID=ubuntu`, `VERSION_ID="26.04"`, `VERSION_CODENAME=resolute` | `check_ubuntu()` accepts it; `_ubuntu_codename` resolves `resolute` |
| PostgreSQL | **18.3** (`postgresql-18`, glibc 2.43) | `npm run db:push:force` created all 136 declared tables; `tests/fresh-db-smoke.ts` passed; `tools/apply-sql-migrations.cjs` applied every supplemental migration and was idempotent on re-run |
| Server boot | — | The built server (`dist/index.js`) booted against that PostgreSQL 18 database: `/api/health` reported `healthy`, `/api/readiness` returned 200, the boot-created tables were added on top of the pushed schema, and the boot log carried no errors. `tests/security-regression.test.ts` also ran against it |
| Node.js | 22.22 in the 26.04 archive | Satisfies `engines.node >= 22.9.0`; `install.sh` still installs Node 22 from the NodeSource `node_22.x nodistro` repo, which is release-independent |
| TimescaleDB | optional | **Live channel not verified** — packagecloud was unreachable from the verification environment, so whether Timescale ships `timescaledb-2-postgresql-18` for `resolute` is still unknown. The installer no longer depends on the answer: `install_timescaledb` detects the PostgreSQL major, tries the `resolute` channel, falls back to the `noble` channel (same PostgreSQL-18 builds) with a warning if `resolute` is not published yet, reports a missing package by name, and after preloading the library proves PostgreSQL came back or restores `postgresql.conf`. Every branch is pinned by `tests/installer-timescaledb.test.sh`, and the degrade path ran for real on 26.04 (no channel reachable → apt left healthy, PostgreSQL 18 untouched) |
| `install_postgresql` + `setup_database` | apt 3.2, no systemd | The real installer functions ran inside the 26.04 environment: PostgreSQL 18 started through `pg_ctlcluster` (no systemd), the `exsiem_db` database and `exsiem_user` role were created with the PostgreSQL 15+ schema grant, `pg_trgm` enabled, `.pgpass` written, and the credential smoke test passed |
| Full `install.sh` run | — | **Not yet on record.** The installer's nginx, UFW, PM2 and systemd-unit steps need a booted host, which the chroot could not provide. CI runs the fresh-database smoke against PostgreSQL 18 on every push (`.github/workflows/fresh-db-smoke.yml`), so the schema half stays proven |

If you complete a full `install.sh` run on a 26.04 host, record it in this table.

## Additional Resources

- [DEPLOYMENT.md](./DEPLOYMENT.md) - Full deployment guide
- [install.sh](../install.sh) - The Ubuntu installer (repo root)
- [tools/validate-install.sh](../tools/validate-install.sh) - Post-install validator

## Getting Help

If you encounter issues specific to a supported Ubuntu release:

1. Check the system logs: `sudo journalctl -f`
2. Verify service status: `sudo systemctl status exsiem`
3. Review the installation logs
4. Open an issue on GitHub with your Ubuntu version and error details