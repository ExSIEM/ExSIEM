# Contributing to ExSIEM

ExSIEM is published by **Stump Industries, LLC** and licensed to everyone under the
GNU GPL v2. Contributions are accepted under the same licence — you keep the
copyright in what you write.

Thank you for your interest in contributing to ExSIEM! This guide will help you get started with contributing to our open source MSSP AI SIEM intelligence platform.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [Development Setup](#development-setup)
- [How to Contribute](#how-to-contribute)
- [Coding Standards](#coding-standards)
- [Testing Guidelines](#testing-guidelines)
- [Submitting Changes](#submitting-changes)
- [Community](#community)

## Code of Conduct

By participating in this project, you agree to abide by our Code of Conduct. Please be respectful and constructive in all interactions.

## Getting Started

### Prerequisites

- Node.js 18+ 
- PostgreSQL 12+
- Git
- Ubuntu 20.04+ (recommended for production)

### Development Setup

1. Fork the repository on GitHub
2. Clone your fork locally:
   ```bash
   git clone https://github.com/your-username/exsiem.git
   cd exsiem
   ```

3. Install dependencies:
   ```bash
   npm install
   ```

4. Set up your development environment:
   ```bash
   cp .env.example .env
   # Edit .env with your development configuration
   ```

5. Initialize the database:
   ```bash
   npm run db:push
   ```

6. Start the development server:
   ```bash
   npm run dev
   ```

## How to Contribute

### Reporting Bugs

Before creating bug reports, please check the existing issues to avoid duplicates. When creating a bug report, include:

- Clear description of the issue
- Steps to reproduce
- Expected vs actual behavior
- Environment details (OS, Node version, etc.)
- Screenshots if applicable

### Suggesting Features

Feature suggestions are welcome! Please:

- Check existing feature requests first
- Provide clear use case and business value
- Consider MSSP-specific requirements
- Explain how it fits with the current architecture

### Contributing Code

We welcome contributions in these areas:

#### Priority Areas for MSSPs
- **Threat Intelligence Feeds**: New data source integrations
- **Log Parsers**: Support for additional security tools
- **AI Models**: Integration with new threat detection models
- **Multi-Tenancy**: Enhanced isolation and management features
- **Reporting**: Custom report generators for clients
- **APIs**: RESTful endpoints for third-party integrations
- **Dashboards**: Customer-facing threat visualizations
- **Automation**: Threat response and remediation workflows

#### Technical Improvements
- Performance optimizations
- Security enhancements
- Documentation improvements
- Bug fixes
- Test coverage improvements

## Coding Standards

### TypeScript Guidelines
- Use strict TypeScript configuration
- Define proper interfaces for all data structures
- Prefer explicit typing over `any`
- Use meaningful variable and function names

### Frontend (React)
- Use functional components with hooks
- Follow the existing component structure
- Use shadcn/ui components when possible
- Implement proper error handling
- Add data-testid attributes for testing

### Backend (Node.js/Express)
- Follow RESTful API conventions
- Implement proper error handling middleware
- Use Zod for request validation
- Maintain security middleware chain
- Add comprehensive logging

### Database (PostgreSQL/Drizzle)
- Use Drizzle ORM for all database operations
- Follow the existing schema patterns
- Add proper indexes for performance
- Maintain referential integrity
- Document schema changes

### Security Requirements
- Never commit secrets or credentials
- Validate all inputs
- Implement proper authentication checks
- Follow OWASP security guidelines
- Test for common vulnerabilities

## File Structure

```
├── client/                 # React frontend application
│   ├── src/
│   │   ├── components/     # Reusable UI components
│   │   ├── pages/          # Page-level components
│   │   ├── hooks/          # Custom React hooks
│   │   ├── lib/            # Frontend utilities
│   │   └── types/          # TypeScript type definitions
├── server/                 # Express backend application
│   ├── routes.ts           # API route definitions
│   ├── security.ts         # Security middleware
│   ├── storage.ts          # Data access layer
│   ├── db.ts              # Database connection
│   └── auth.ts             # Authentication logic
├── shared/                 # Shared code between frontend/backend
│   └── schema.ts           # Database schema and types
├── deploy/                 # Deployment configurations
├── docs/                   # Additional documentation
└── scripts/                # Build and deployment scripts
```

## Testing Guidelines

### Running the database-backed gates in a sandbox (no systemd)

Three external reviews in a row could not run the live half of the DB-backed
gates, and each reported the same cause. V67 put it plainly: provisioning
PostgreSQL "stalled in the `ssl-cert` post-install operation". That is not an
ExSIEM failure. It is what `apt install postgresql` does in a container with no
systemd and no TTY — the postinst asks debconf a question, debconf waits on a
terminal that is not there, and it hangs. (`install.sh` is immune: it exports
`DEBIAN_FRONTEND=noninteractive` before its first apt call. A hand-run
`apt install` in a sandbox is not.)

```bash
npm run build                                   # dist/index.js must exist
eval "$(bash tools/sandbox-postgres.sh)"        # exports DATABASE_URL + SESSION_SECRET
npx tsx tests/offense-delete-detaches-case.test.ts
bash tools/sandbox-postgres.sh --stop
```

The script initialises a private cluster under `/tmp` and starts it with
`pg_ctl` — no systemd, no debconf, nothing written outside its data directory.
It also handles the three things that reliably bite in a sandbox: PostgreSQL
refuses to run as root (so the cluster runs as `nobody`), `/var/run/postgresql`
is usually not writable (so the socket directory is redirected), and a killed
container leaves a stale `postmaster.pid` that makes `pg_ctl` refuse to start.

**`drizzle-kit push` alone is not enough**, and this is the step most likely to
be missed. 56 tables — `cases` among them — are created by the server at boot
and are listed in `BOOT_CREATED_TABLES` in `drizzle.config.ts` precisely so the
push never proposes dropping them. On a push-only database the case gates fail
with `relation "cases" does not exist`, which reads like a product bug and is
not one; CI avoids it because the app boots in the same job first. The script
does the same: it boots the built server once, waits for the tables, and stops
it.

### Testing the installer on non-Ubuntu-24 images (CI only)

`install.sh` refuses to run unless the host is Ubuntu 24.04 LTS — exactly that
release, not "24.04 or newer" (TimescaleDB / glibc / Node version mismatches
made older releases fail in confusing ways, and the interim releases are
untested and short-lived). To exercise the rest of the installer in CI on a different
base image, set `EXSIEM_ALLOW_UNSUPPORTED_OS=1` — it skips only the OS gate and
prints a loud warning. **Never use this for a production install.**

```bash
sudo EXSIEM_ALLOW_UNSUPPORTED_OS=1 bash install.sh --yes --offline
```

### Unit Tests
- Write tests for utility functions
- Test API endpoints with different scenarios
- Mock external dependencies
- Aim for good coverage of critical paths

### Integration Tests
- Test complete user workflows
- Verify database operations
- Test authentication flows
- Validate API responses

### Security Tests
- Test authentication and authorization
- Validate input sanitization
- Test rate limiting
- Verify tenant isolation

### MSSP-Specific Tests
- Multi-tenant data isolation
- Client dashboard functionality
- Threat intelligence accuracy
- Reporting system reliability

## Submitting Changes

### Pull Request Process

1. Create a feature branch from `main`:
   ```bash
   git checkout -b feature/your-feature-name
   ```

2. Make your changes following the coding standards

3. Add or update tests as needed

4. Update documentation **in the same commit**, not as a follow-up. If the change
   touches install steps, environment variables, first-run behaviour or a user-visible
   feature, `README.md` is part of the change — the front door has drifted behind the
   code three times, and each time an external auditor found it before we did. Put the
   detail in `docs/CONFIGURATION.md` and have README point at it. A new setting an
   operator must choose early goes in a `[first-run]` section of `.env.example`, which
   `tests/first-run-docs-coverage.test.ts` then holds the install guides to.

5. Commit your changes with clear messages:
   ```bash
   git commit -m "feat: add threat intelligence feed for AlienVault OTX"
   ```

6. Push to your fork:
   ```bash
   git push origin feature/your-feature-name
   ```

7. Open a pull request with:
   - Clear title and description
   - Reference any related issues
   - Screenshots for UI changes
   - Test results if applicable

### Commit Message Format
Use conventional commits format:
- `feat:` new feature
- `fix:` bug fix
- `docs:` documentation changes
- `style:` formatting changes
- `refactor:` code restructuring
- `test:` adding tests
- `chore:` maintenance tasks

## MSSP Business Considerations

### Enterprise Features
Consider these aspects when contributing:
- **Scalability**: Will it handle multiple clients?
- **Compliance**: Does it support security frameworks?
- **Integration**: Can it connect with existing tools?
- **Customization**: Is it configurable per client?
- **Monitoring**: Can MSPs track system health?

### Commercial Opportunities
- Core platform remains open source
- Premium features for enterprise deployments
- Professional services and support
- Custom integrations and consulting
- Hosted/SaaS offerings

## Community

### Getting Help
- GitHub Issues for bug reports and feature requests
- Documentation for setup and usage guides
- Community discussions for general questions

### Stay Updated
- Star the repository for updates
- Watch for release announcements
- Follow project roadmap discussions

### Recognition
Contributors will be:
- Listed in project credits
- Mentioned in release notes
- Invited to community events
- Eligible for swag and recognition

## Development Roadmap

### Short Term (3 months)
- Enhanced multi-tenancy features
- Additional log format support
- Improved threat intelligence APIs
- Performance optimizations

### Medium Term (6 months)
- Advanced analytics dashboard
- Custom report builders
- Integration marketplace
- Mobile-responsive UI

### Long Term (12 months)
- Machine learning pipeline
- Advanced threat hunting tools
- Compliance reporting suite
- Partner ecosystem platform

## License

ExSIEM is free and open source under the **GNU General Public License v2.0**
(see [LICENSING.md](LICENSING.md)). By submitting a contribution you agree that
it is licensed under the **GPLv2**, and you represent that you have the right to
make the contribution and that it does not infringe any third party's rights.

---

Thank you for helping make ExSIEM the best open source threat intelligence platform for MSSPs!

## Releasing

Releasing is automatic: update `CHANGELOG.md`, bump the `version` in
`package.json`, and push/merge to `main`. When CI completes successfully, the
**Release** workflow tags that exact green commit as `v<version>` and
publishes a GitHub Release with notes pulled from the matching `CHANGELOG.md`
section. If a release for the current version already exists it does nothing,
so ordinary pushes never re-release. It can also be run manually (Actions tab
→ Release → Run workflow), optionally with an explicit tag. Nothing can get
tagged that didn't pass all CI jobs.

## Branch protection

`.github/rulesets/main-ci-gate.json` is an importable ruleset requiring all
seven CI jobs to pass (and the branch to be up to date) before changes land on
the default branch, with no PR requirement. A repo admin applies it once via
**Settings → Rules → Rulesets → Import a ruleset** and selecting that file.
