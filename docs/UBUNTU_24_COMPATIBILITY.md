# Ubuntu 24.04.3 LTS Compatibility Guide

## Overview

ExSIEM has been thoroughly tested and optimized for Ubuntu 24.04.3 LTS deployment. This guide outlines the specific compatibility measures and optimizations implemented.

## Compatibility Features

### System Requirements
> These values mirror the canonical installer, [`install.sh`](../install.sh). Its `check_ubuntu()`
> gate **requires Ubuntu 24.04 LTS, and only 24.04 LTS** (22.04 and earlier are rejected — TimescaleDB / glibc /
> Node version mismatches), and its Node.js APT repo is pinned to **`node_22.x`**. If this table ever
> disagrees with the installer, the installer wins.

- **Supported Versions**: Ubuntu 24.04 LTS only, any point release (64-bit x86_64 or ARM64)
- **Fully Tested On**: Ubuntu 24.04.3 LTS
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
- **Version**: Uses Ubuntu 24.04 default PostgreSQL packages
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
- PostgreSQL from Ubuntu 24.04 packages

## Deployment Methods

### 1. Quick Deploy Script
```bash
# Download and run the installer (install.sh is the canonical installer)
curl -fsSL https://raw.githubusercontent.com/Arkus626/ExSIEM-fixed/main/install.sh | sudo bash
```

### 2. Ubuntu Install Script
```bash
# Direct Ubuntu installation script (lives at the repo root, not deploy/)
curl -fsSL https://raw.githubusercontent.com/Arkus626/ExSIEM-fixed/main/install.sh | sudo bash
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
2. **Upgrade** the host to Ubuntu 24.04 LTS — ExSIEM will not install until you have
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

`install.sh`'s `check_ubuntu` is the single source of truth and it accepts
**24.04 LTS only**. This table said "Full Support / Tested" for 20.04 and 22.04
while the installer exited on both — an operator reading it would have provisioned
a host the install refuses. TimescaleDB, glibc and the Node 22 packages are the
reason; `EXSIEM_ALLOW_UNSUPPORTED_OS=1` exists for CI images and is not a
supported production path.

## Additional Resources

- [DEPLOYMENT.md](./DEPLOYMENT.md) - Full deployment guide
- [install.sh](../install.sh) - The Ubuntu 24.04 installer (repo root)
- [tools/validate-install.sh](../tools/validate-install.sh) - Post-install validator

## Getting Help

If you encounter issues specific to Ubuntu 24.04.3 LTS:

1. Check the system logs: `sudo journalctl -f`
2. Verify service status: `sudo systemctl status exsiem`
3. Review the installation logs
4. Open an issue on GitHub with your Ubuntu version and error details