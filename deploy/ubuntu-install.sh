#!/bin/bash

# ExSIEM - Ubuntu Installation Script
# Version: 2.6.0 (March 2026)
# Supported: Ubuntu 22.04 LTS, Ubuntu 24.04 LTS
#
# Features:
# - AI-powered threat detection and multi-tenant SIEM
# - Multi-LLM security analysis pipeline
# - ML entity profiling and IOC correlation
# - SOAR playbooks, UEBA, dark web monitoring
# - Enterprise compliance reporting (SOC2, HIPAA, PCI-DSS, NIST, ISO 27001)

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

INSTALL_DIR="/opt/exsiem"
SERVICE_USER="exsiem"
DB_NAME="exsiem_db"
DB_USER="exsiem_user"
NGINX_AVAILABLE="/etc/nginx/sites-available"
NGINX_ENABLED="/etc/nginx/sites-enabled"

print_status()  { echo -e "${BLUE}[INFO]${NC} $1"; }
print_success() { echo -e "${GREEN}[SUCCESS]${NC} $1"; }
print_warning() { echo -e "${YELLOW}[WARNING]${NC} $1"; }
print_error()   { echo -e "${RED}[ERROR]${NC} $1"; }

check_root() {
    if [[ $EUID -ne 0 ]]; then
        print_error "This script must be run as root"
        echo "Usage: sudo bash ubuntu-install.sh"
        exit 1
    fi
}

check_ubuntu_version() {
    if ! command -v lsb_release &>/dev/null; then
        print_error "lsb_release not found. Please ensure you're running Ubuntu."
        exit 1
    fi

    VERSION=$(lsb_release -rs)
    MAJOR_VERSION=${VERSION%.*}

    if [[ $MAJOR_VERSION -lt 22 ]]; then
        print_error "Ubuntu 22.04 or higher is required. Current version: $VERSION"
        exit 1
    fi

    print_success "Ubuntu $VERSION detected — supported!"
}

update_system() {
    print_status "Updating system packages..."
    apt-get update -qq && apt-get upgrade -y -q
    print_success "System packages updated"
}

install_nodejs() {
    print_status "Installing Node.js 20 LTS..."

    apt-get remove -y nodejs npm 2>/dev/null || true

    curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
    apt-get install -y nodejs

    NODE_VERSION=$(node --version)
    NPM_VERSION=$(npm --version)
    print_success "Node.js $NODE_VERSION and npm $NPM_VERSION installed"

    npm install -g pm2
    print_success "PM2 process manager installed"
}

install_postgresql() {
    print_status "Installing PostgreSQL..."

    apt-get update -qq
    apt-get install -y postgresql postgresql-contrib postgresql-client

    systemctl start postgresql
    systemctl enable postgresql

    print_success "PostgreSQL installed and started"
}

setup_database() {
    print_status "Setting up database..."

    DB_PASSWORD=$(openssl rand -base64 32)

    sudo -u postgres psql <<EOF
CREATE DATABASE ${DB_NAME};
CREATE USER ${DB_USER} WITH PASSWORD '${DB_PASSWORD}';
GRANT ALL PRIVILEGES ON DATABASE ${DB_NAME} TO ${DB_USER};
ALTER USER ${DB_USER} CREATEDB;
\q
EOF

    # PostgreSQL 15+ requires explicit schema grants
    PG_VERSION=$(sudo -u postgres psql -tAc "SHOW server_version_num;")
    if [[ $PG_VERSION -ge 150000 ]]; then
        sudo -u postgres psql -d "${DB_NAME}" -c "GRANT ALL ON SCHEMA public TO ${DB_USER};"
    fi

    echo "DB_PASSWORD=${DB_PASSWORD}" >> /tmp/exsiem-credentials
    print_success "Database and user created"
}

install_nginx() {
    print_status "Installing Nginx..."

    apt-get install -y nginx

    systemctl start nginx
    systemctl enable nginx

    if systemctl is-active --quiet ufw; then
        ufw allow 'Nginx Full'
        ufw allow 5514/udp   # Syslog UDP receiver
        ufw allow 5514/tcp   # Syslog TCP receiver
        print_status "Firewall rules added for Nginx and syslog (port 5514)"
    fi

    print_success "Nginx installed and configured"
}

create_system_user() {
    print_status "Creating system user..."

    if ! id "$SERVICE_USER" &>/dev/null; then
        useradd --system --shell /bin/bash --home-dir "$INSTALL_DIR" --create-home "$SERVICE_USER"
        print_success "User $SERVICE_USER created"
    else
        print_warning "User $SERVICE_USER already exists"
    fi
}

setup_application() {
    print_status "Setting up ExSIEM..."

    mkdir -p "$INSTALL_DIR"
    cd "$INSTALL_DIR"

    # Determine the source tree.  Prefer running in-place; fall back to
    # a clone if EXSIEM_REPO_URL is supplied via environment.
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

    if [[ -d ".git" ]]; then
        print_status "Updating existing installation..."
        sudo -u "$SERVICE_USER" git pull origin main
    elif [[ -f "$REPO_ROOT/package.json" ]] && grep -q '"exsiem"' "$REPO_ROOT/package.json" 2>/dev/null; then
        print_status "Copying application files from source tree..."
        rsync -a --exclude='node_modules' --exclude='.git' --exclude='logs/*.gz' \
              "$REPO_ROOT/" "$INSTALL_DIR/"
        chown -R "$SERVICE_USER":"$SERVICE_USER" "$INSTALL_DIR"
        print_success "Application files copied from local source"
    elif [[ -n "${EXSIEM_REPO_URL:-}" ]]; then
        print_status "Cloning ExSIEM from $EXSIEM_REPO_URL..."
        git clone --depth 1 "$EXSIEM_REPO_URL" .
        chown -R "$SERVICE_USER":"$SERVICE_USER" "$INSTALL_DIR"
        print_success "Application cloned from $EXSIEM_REPO_URL"
    else
        print_error "No ExSIEM source found. Either:"
        print_error "  1. Run this script from inside the ExSIEM source directory, or"
        print_error "  2. Set EXSIEM_REPO_URL=https://your-git-host/exsiem.git before running"
        exit 1
    fi

    print_status "Installing application dependencies..."
    sudo -u "$SERVICE_USER" npm ci

    print_status "Building application..."
    sudo -u "$SERVICE_USER" npm run build

    print_success "Application setup complete"
}

create_env_config() {
    print_status "Creating environment configuration..."

    SESSION_SECRET=$(openssl rand -base64 64)
    DB_PASSWORD=$(grep "DB_PASSWORD=" /tmp/exsiem-credentials | cut -d'=' -f2)

    cat > "$INSTALL_DIR/.env" <<EOF
# ExSIEM Production Environment Configuration
NODE_ENV=production

# Database
DATABASE_URL=postgresql://${DB_USER}:${DB_PASSWORD}@localhost:5432/${DB_NAME}
PGHOST=localhost
PGPORT=5432
PGUSER=${DB_USER}
PGPASSWORD=${DB_PASSWORD}
PGDATABASE=${DB_NAME}

# Session Security
SESSION_SECRET=${SESSION_SECRET}

# Server
PORT=5000
HOST=0.0.0.0

# Optional: AI Model APIs (add your keys here)
# OPENAI_API_KEY=sk-...
# ANTHROPIC_API_KEY=sk-ant-...

# Optional: Email Notifications
# SENDGRID_API_KEY=SG....

# Optional: Slack Integration
# SLACK_BOT_TOKEN=xoxb-...
# SLACK_CHANNEL_ID=C...

# Security
RATE_LIMIT_ENABLED=true
TENANT_ISOLATION_ENABLED=true
AUDIT_LOGGING_ENABLED=true
EOF

    chown "$SERVICE_USER":"$SERVICE_USER" "$INSTALL_DIR/.env"
    chmod 600 "$INSTALL_DIR/.env"

    print_success "Environment configuration created at $INSTALL_DIR/.env"
    print_warning "Edit $INSTALL_DIR/.env to add your API keys before starting"
}

init_database() {
    print_status "Initializing database schema..."
    cd "$INSTALL_DIR"
    # Load the .env so DATABASE_URL is available
    set -a; source "$INSTALL_DIR/.env"; set +a
    # Non-interactive push: auto-answer 'y' to any prompts (only appears for destructive schema changes)
    yes | sudo -u "$SERVICE_USER" -E npm run db:push 2>&1 || true
    print_success "Database schema initialized"
}

create_systemd_service() {
    print_status "Creating systemd service..."

    cat > /etc/systemd/system/exsiem.service <<EOF
[Unit]
Description=ExSIEM - Multi-Tenant MSSP SIEM Platform
After=network.target postgresql.service

[Service]
Type=simple
User=${SERVICE_USER}
WorkingDirectory=${INSTALL_DIR}
ExecStart=/usr/bin/node dist/index.js
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=exsiem
Environment=NODE_ENV=production
EnvironmentFile=${INSTALL_DIR}/.env

# Security hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=${INSTALL_DIR} /var/log/exsiem

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable exsiem
    systemctl start exsiem

    # Wait briefly and verify service started
    sleep 5
    if systemctl is-active --quiet exsiem; then
        print_success "ExSIEM service started successfully"
    else
        print_warning "ExSIEM service may not have started — check logs: journalctl -u exsiem -n 50"
    fi
}

configure_nginx() {
    print_status "Configuring Nginx reverse proxy..."

    cat > "$NGINX_AVAILABLE/exsiem" <<'NGINX'
upstream exsiem_backend {
    server 127.0.0.1:5000;
    keepalive 32;
}

server {
    listen 80;
    server_name _;

    location / {
        proxy_pass http://exsiem_backend;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_cache_bypass $http_upgrade;
        proxy_redirect off;

        proxy_connect_timeout 60s;
        proxy_send_timeout 60s;
        proxy_read_timeout 300s;
    }

    client_max_body_size 100M;
    server_tokens off;

    gzip on;
    gzip_vary on;
    gzip_min_length 1024;
    gzip_types text/plain text/css text/xml text/javascript application/javascript application/json application/xml+rss;
}

# SSL Template — enable after obtaining a certificate (e.g. via Certbot)
# server {
#     listen 443 ssl http2;
#     server_name your-domain.com;
#     ssl_certificate /etc/letsencrypt/live/your-domain.com/fullchain.pem;
#     ssl_certificate_key /etc/letsencrypt/live/your-domain.com/privkey.pem;
#     ssl_protocols TLSv1.2 TLSv1.3;
#     ssl_prefer_server_ciphers off;
#     location / { proxy_pass http://exsiem_backend; ... }
# }
NGINX

    ln -sf "$NGINX_AVAILABLE/exsiem" "$NGINX_ENABLED/"
    rm -f "$NGINX_ENABLED/default"

    nginx -t
    systemctl reload nginx

    print_success "Nginx configured as reverse proxy"
}

setup_log_rotation() {
    print_status "Setting up log rotation..."

    mkdir -p /var/log/exsiem
    chown "$SERVICE_USER":"$SERVICE_USER" /var/log/exsiem

    cat > /etc/logrotate.d/exsiem <<EOF
/var/log/exsiem/*.log {
    daily
    missingok
    rotate 52
    compress
    delaycompress
    notifempty
    create 644 ${SERVICE_USER} ${SERVICE_USER}
    postrotate
        systemctl reload exsiem > /dev/null 2>&1 || true
    endscript
}
EOF

    print_success "Log rotation configured"
}

setup_backup() {
    print_status "Setting up backup script..."

    mkdir -p /opt/exsiem-backup

    cat > /opt/exsiem-backup/backup.sh <<'EOF'
#!/bin/bash
BACKUP_DIR="/opt/exsiem-backup"
DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_NAME="exsiem_backup_${DATE}"

mkdir -p "${BACKUP_DIR}/${BACKUP_NAME}"

# Database backup
sudo -u postgres pg_dump exsiem_db > "${BACKUP_DIR}/${BACKUP_NAME}/database.sql"

# Application config backup
cp /opt/exsiem/.env "${BACKUP_DIR}/${BACKUP_NAME}/" 2>/dev/null || true

# Uploads backup
[[ -d "/opt/exsiem/uploads" ]] && cp -r /opt/exsiem/uploads "${BACKUP_DIR}/${BACKUP_NAME}/"

# Create tarball
cd "${BACKUP_DIR}"
tar -czf "${BACKUP_NAME}.tar.gz" "${BACKUP_NAME}"
rm -rf "${BACKUP_NAME}"

# Keep last 14 backups
find "${BACKUP_DIR}" -name "exsiem_backup_*.tar.gz" -mtime +14 -delete

echo "Backup completed: ${BACKUP_NAME}.tar.gz"
EOF

    chmod +x /opt/exsiem-backup/backup.sh
    echo "0 2 * * * root /opt/exsiem-backup/backup.sh" > /etc/cron.d/exsiem-backup

    print_success "Backup script and cron job created"
}

create_update_script() {
    print_status "Creating update script..."

    cat > /usr/local/bin/exsiem-update <<'EOF'
#!/bin/bash
set -e

INSTALL_DIR="/opt/exsiem"
SERVICE_USER="exsiem"

echo "Updating ExSIEM..."

systemctl stop exsiem

cp -r "$INSTALL_DIR" "/tmp/exsiem-backup-$(date +%s)"

cd "$INSTALL_DIR"
sudo -u "$SERVICE_USER" git pull origin main
sudo -u "$SERVICE_USER" npm ci
sudo -u "$SERVICE_USER" npm run build
sudo -u "$SERVICE_USER" npm run db:push

systemctl start exsiem

sleep 5
if systemctl is-active --quiet exsiem; then
    echo "ExSIEM updated successfully!"
else
    echo "Service failed to start. Check logs: journalctl -u exsiem"
    exit 1
fi
EOF

    chmod +x /usr/local/bin/exsiem-update

    print_success "Update script created at /usr/local/bin/exsiem-update"
}

display_final_instructions() {
    SERVER_IP=$(ip route get 8.8.8.8 2>/dev/null | sed -n '/src/{s/.*src *\([^ ]*\).*/\1/p;q}' || echo "your-server-ip")

    print_success "ExSIEM installation completed!"
    echo ""
    echo "========================================"
    echo "         INSTALLATION SUMMARY"
    echo "========================================"
    echo ""
    echo "  Application:  $INSTALL_DIR"
    echo "  Service user: $SERVICE_USER"
    echo "  Database:     $DB_NAME"
    echo "  Systemd:      exsiem.service"
    echo "  Nginx:        reverse proxy on port 80"
    echo ""
    echo "  Access ExSIEM at: http://$SERVER_IP"
    echo ""
    echo "========================================"
    echo "           NEXT STEPS"
    echo "========================================"
    echo ""
    echo "1. Edit $INSTALL_DIR/.env to add your API keys"
    echo "   (OpenAI, Anthropic, SendGrid, Slack, etc.)"
    echo "   then restart: systemctl restart exsiem"
    echo ""
    echo "2. Set up SSL/TLS with Certbot:"
    echo "   apt install certbot python3-certbot-nginx"
    echo "   certbot --nginx -d your-domain.com"
    echo ""
    echo "3. Create your first admin user:"
    echo "   Open http://$SERVER_IP in a browser"
    echo "   You will see an 'Initial Setup' screen"
    echo "   Enter your email + password to create the admin account"
    echo "   (There are NO default credentials — you set them now)"
    echo ""
    echo "4. Send logs to ExSIEM (no agent needed):"
    echo "   Syslog UDP:  point devices to $SERVER_IP:5514 (UDP)"
    echo "   Syslog TCP:  point devices to $SERVER_IP:5514 (TCP)"
    echo "   HTTP/Beats:  POST http://$SERVER_IP/api/logs/ingest"
    echo "                Header: Authorization: Bearer <agent-token>"
    echo ""
    echo "5. Local AI (GPU/CPU) — Ollama example:"
    echo "   Install:  curl -fsSL https://ollama.com/install.sh | sh"
    echo "   Pull:     ollama pull llama3"
    echo "   In ExSIEM, go to AI Models → Add Model → Type: Ollama"
    echo "   Endpoint: http://localhost:11434"
    echo ""
    echo "========================================"
    echo "          USEFUL COMMANDS"
    echo "========================================"
    echo ""
    echo "  systemctl status exsiem          # Service status"
    echo "  systemctl restart exsiem         # Restart service"
    echo "  journalctl -u exsiem -f          # Live logs"
    echo "  exsiem-update                    # Update to latest"
    echo "  /opt/exsiem-backup/backup.sh     # Manual backup"
    echo "  sudo -u postgres psql $DB_NAME   # Database access"
    echo ""

    rm -f /tmp/exsiem-credentials

    print_warning "Secure your installation:"
    print_warning "  1. Enable SSL/TLS with Certbot"
    print_warning "  2. Add your API keys to .env"
    print_warning "  3. Configure firewall (ufw allow 22,80,443/tcp)"
}

main() {
    echo "========================================"
    echo "    ExSIEM Installation Script"
    echo "    Ubuntu 22.04 / 24.04 LTS"
    echo "========================================"
    echo ""

    check_root
    check_ubuntu_version

    print_status "Starting installation..."

    update_system
    install_nodejs
    install_postgresql
    install_nginx
    create_system_user
    setup_database
    setup_application
    create_env_config
    init_database
    create_systemd_service
    configure_nginx
    setup_log_rotation
    setup_backup
    create_update_script

    display_final_instructions
}

main "$@"
