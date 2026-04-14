#!/bin/bash

# ExSIEM - Quick Deployment Script
# Version: 0.7.1 (March 2026)
# One-command deployment for Ubuntu servers (20.04+ through 24.04.3 LTS)
# Optimized and tested for Ubuntu 24.04.3 LTS
#
# Features included in 2.5.0:
# - AI Task Assignment System (BYOA) with task-based model routing
# - Production SIEM with alerts, correlation rules, and compliance reporting
# - Multi-tenant architecture with complete data isolation

set -e

# Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Print functions
print_info() { echo -e "${BLUE}[INFO]${NC} $1"; }
print_success() { echo -e "${GREEN}[SUCCESS]${NC} $1"; }
print_warning() { echo -e "${YELLOW}[WARNING]${NC} $1"; }
print_error() { echo -e "${RED}[ERROR]${NC} $1"; }

# Configuration
REPO_URL="${EXSIEM_REPO_URL:-https://github.com/your-username/exsiem.git}"
INSTALL_DIR="/opt/exsiem"
SERVICE_USER="exsiem"
DOMAIN=""
EMAIL=""
DEPLOYMENT_MODE="development"

# Function to display usage
usage() {
    cat << EOF
ExSIEM - Quick Deployment Script

Usage: $0 [OPTIONS]

OPTIONS:
    -d, --domain DOMAIN       Domain name for HTTPS setup
    -e, --email EMAIL         Email for SSL certificate (Let's Encrypt)
    -p, --production          Deploy in production mode
    -h, --help               Show this help message

EXAMPLES:
    # Development deployment (HTTP only)
    sudo bash quick-deploy.sh

    # Production deployment with HTTPS
    sudo bash quick-deploy.sh -d exsiem.example.com -e admin@example.com -p

    # Custom domain without SSL
    sudo bash quick-deploy.sh -d exsiem.local

REQUIREMENTS:
    - Ubuntu 20.04+ through 24.04.3 LTS (fully tested on Ubuntu 24.04.3)
    - Root or sudo access
    - Internet connection
    - At least 2GB RAM and 10GB disk space

For detailed installation guide, see: docs/DEPLOYMENT.md
EOF
}

# Parse command line arguments
parse_args() {
    while [[ $# -gt 0 ]]; do
        case $1 in
            -d|--domain)
                DOMAIN="$2"
                shift 2
                ;;
            -e|--email)
                EMAIL="$2"
                shift 2
                ;;
            -p|--production)
                DEPLOYMENT_MODE="production"
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                print_error "Unknown option: $1"
                usage
                exit 1
                ;;
        esac
    done
}

# System requirements check
check_requirements() {
    print_info "Checking system requirements..."

    # Check if running as root
    if [[ $EUID -ne 0 ]]; then
        print_error "This script must be run as root (use sudo)"
        exit 1
    fi

    # Check Ubuntu version
    if ! command -v lsb_release &> /dev/null; then
        print_error "lsb_release not found. Ensure you're running Ubuntu."
        exit 1
    fi

    VERSION=$(lsb_release -rs)
    MAJOR_VERSION=${VERSION%.*}
    if [[ $MAJOR_VERSION -lt 20 ]]; then
        print_error "Ubuntu 20.04 or higher required. Current: $VERSION"
        exit 1
    fi
    
    # Explicit support message for Ubuntu 24.04
    if [[ $VERSION == "24.04"* ]]; then
        print_success "Ubuntu $VERSION detected - Fully supported and tested!"
    else
        print_success "Ubuntu $VERSION detected"
    fi

    # Check available disk space (minimum 10GB)
    AVAILABLE_SPACE=$(df / | awk 'NR==2 {printf "%.0f", $4/1024/1024}')
    if [[ $AVAILABLE_SPACE -lt 10 ]]; then
        print_error "Insufficient disk space. Need 10GB, have ${AVAILABLE_SPACE}GB"
        exit 1
    fi

    # Check available memory (minimum 1GB)
    AVAILABLE_MEMORY=$(free -m | awk 'NR==2{printf "%.0f", $2/1024}')
    if [[ $AVAILABLE_MEMORY -lt 1 ]]; then
        print_warning "Low memory detected (${AVAILABLE_MEMORY}GB). 2GB+ recommended."
    fi

    print_success "System requirements check passed"
}

# Install Docker and Docker Compose
install_docker() {
    print_info "Installing Docker and Docker Compose..."

    # Remove old Docker installations
    apt remove -y docker docker-engine docker.io containerd runc 2>/dev/null || true

    # Install prerequisites
    apt update
    apt install -y ca-certificates curl gnupg lsb-release

    # Add Docker GPG key
    mkdir -p /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg

    # Add Docker repository
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(lsb_release -cs) stable" | tee /etc/apt/sources.list.d/docker.list > /dev/null

    # Install Docker
    apt update
    apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

    # Start and enable Docker
    systemctl start docker
    systemctl enable docker

    # Add service user to docker group
    usermod -aG docker $SERVICE_USER 2>/dev/null || true

    print_success "Docker installed successfully"
}

# Download and setup application
setup_application() {
    print_info "Setting up ExSIEM..."

    # Create installation directory
    mkdir -p $INSTALL_DIR
    cd $INSTALL_DIR

    # Clone repository
    if [[ -d ".git" ]]; then
        print_info "Updating existing installation..."
        git pull origin main
    else
        print_info "Cloning ExSIEM..."
        git clone $REPO_URL .
    fi

    # Create service user
    if ! id "$SERVICE_USER" &>/dev/null; then
        useradd --system --shell /bin/bash --home-dir $INSTALL_DIR --create-home $SERVICE_USER
    fi

    chown -R $SERVICE_USER:$SERVICE_USER $INSTALL_DIR

    print_success "Application setup complete"
}

# Generate configuration files
generate_config() {
    print_info "Generating configuration files..."

    # Generate random passwords
    DB_PASSWORD=$(openssl rand -base64 32 | tr -d '/')
    SESSION_SECRET=$(openssl rand -base64 64 | tr -d '/')
    REDIS_PASSWORD=$(openssl rand -base64 32 | tr -d '/')

    # Create .env file
    cat > $INSTALL_DIR/.env << EOF
# ExSIEM - Generated Configuration
# Generated on: $(date)

# Application
NODE_ENV=${DEPLOYMENT_MODE}
PORT=5000
HOST=0.0.0.0

# Database
DATABASE_URL=postgresql://exsiem:${DB_PASSWORD}@postgres:5432/exsiem_db
PGHOST=postgres
PGPORT=5432
PGUSER=exsiem
PGPASSWORD=${DB_PASSWORD}
PGDATABASE=exsiem_db

# Security
SESSION_SECRET=${SESSION_SECRET}
RATE_LIMIT_ENABLED=true
TENANT_ISOLATION_ENABLED=true
AUDIT_LOGGING_ENABLED=true

# Redis
REDIS_PASSWORD=${REDIS_PASSWORD}

# Domain configuration
${DOMAIN:+OIDC_DOMAINS=$DOMAIN}

# TODO: Configure these values after deployment
# OIDC_CLIENT_ID=your-oauth-client-id
# ISSUER_URL=https://your-auth-provider.com
# OPENAI_API_KEY=your-openai-api-key
# SENDGRID_API_KEY=your-sendgrid-api-key
EOF

    chown $SERVICE_USER:$SERVICE_USER $INSTALL_DIR/.env
    chmod 600 $INSTALL_DIR/.env

    print_success "Configuration files generated"
}

# Setup SSL/HTTPS with Let's Encrypt
setup_ssl() {
    if [[ -n "$DOMAIN" && -n "$EMAIL" && "$DEPLOYMENT_MODE" == "production" ]]; then
        print_info "Setting up SSL certificate with Let's Encrypt..."

        # Install certbot
        apt install -y certbot python3-certbot-nginx

        # Create nginx configuration with SSL
        mkdir -p $INSTALL_DIR/deploy/ssl

        # Update nginx configuration for SSL
        sed -i "s/server_name _;/server_name $DOMAIN;/" $INSTALL_DIR/deploy/nginx.conf

        # Enable SSL configuration in nginx.conf
        sed -i '/#.*server {/,/#.*}/ { s/#//g; }' $INSTALL_DIR/deploy/nginx.conf
        sed -i "s|/path/to/your/certificate.crt|/etc/letsencrypt/live/$DOMAIN/fullchain.pem|g" $INSTALL_DIR/deploy/nginx.conf
        sed -i "s|/path/to/your/private.key|/etc/letsencrypt/live/$DOMAIN/privkey.pem|g" $INSTALL_DIR/deploy/nginx.conf

        print_success "SSL configuration prepared"
        print_warning "SSL certificate will be generated after first deployment"
    fi
}

# Deploy with Docker Compose
deploy_application() {
    print_info "Deploying ExSIEM..."

    cd $INSTALL_DIR

    # Build and start services
    sudo -u $SERVICE_USER docker compose -f deploy/docker-compose.yml up -d --build

    # Wait for services to start
    print_info "Waiting for services to start..."
    sleep 30

    # Check if services are running
    if sudo -u $SERVICE_USER docker compose -f deploy/docker-compose.yml ps | grep -q "Up"; then
        print_success "Services started successfully"
    else
        print_error "Some services failed to start. Check logs:"
        sudo -u $SERVICE_USER docker compose -f deploy/docker-compose.yml logs
        exit 1
    fi

    print_success "Deployment completed successfully"
}

# Obtain SSL certificate (after deployment)
obtain_ssl_cert() {
    if [[ -n "$DOMAIN" && -n "$EMAIL" && "$DEPLOYMENT_MODE" == "production" ]]; then
        print_info "Obtaining SSL certificate..."

        # Stop nginx temporarily
        sudo -u $SERVICE_USER docker compose -f $INSTALL_DIR/deploy/docker-compose.yml stop nginx

        # Obtain certificate
        certbot certonly --standalone -d $DOMAIN --email $EMAIL --agree-tos --no-eff-email

        # Copy certificates to docker volume
        mkdir -p $INSTALL_DIR/deploy/ssl
        cp /etc/letsencrypt/live/$DOMAIN/fullchain.pem $INSTALL_DIR/deploy/ssl/certificate.crt
        cp /etc/letsencrypt/live/$DOMAIN/privkey.pem $INSTALL_DIR/deploy/ssl/private.key
        chown -R $SERVICE_USER:$SERVICE_USER $INSTALL_DIR/deploy/ssl

        # Restart nginx with SSL
        sudo -u $SERVICE_USER docker compose -f $INSTALL_DIR/deploy/docker-compose.yml start nginx

        print_success "SSL certificate installed"
    fi
}

# Setup monitoring and maintenance
setup_maintenance() {
    print_info "Setting up monitoring and maintenance..."

    # Create update script
    cat > /usr/local/bin/exsiem-update << 'EOF'
#!/bin/bash
set -e
cd /opt/exsiem
git pull origin main
sudo -u exsiem docker compose -f deploy/docker-compose.yml up -d --build
echo "ExSIEM updated successfully"
EOF
    chmod +x /usr/local/bin/exsiem-update

    # Create backup script
    cat > /usr/local/bin/exsiem-backup << 'EOF'
#!/bin/bash
set -e
BACKUP_DIR="/opt/exsiem-backups"
DATE=$(date +%Y%m%d_%H%M%S)
mkdir -p $BACKUP_DIR

# Backup database
sudo -u exsiem docker compose -f /opt/exsiem/deploy/docker-compose.yml exec -T postgres pg_dump -U exsiem exsiem_db > $BACKUP_DIR/db_backup_$DATE.sql

# Backup configuration
cp /opt/exsiem/.env $BACKUP_DIR/env_backup_$DATE

echo "Backup completed: $BACKUP_DIR"
EOF
    chmod +x /usr/local/bin/exsiem-backup

    # Setup daily backups
    echo "0 2 * * * root /usr/local/bin/exsiem-backup" > /etc/cron.d/exsiem-backup

    # Setup SSL certificate renewal (if SSL is configured)
    if [[ -n "$DOMAIN" && "$DEPLOYMENT_MODE" == "production" ]]; then
        echo "0 3 * * * root certbot renew --quiet && /usr/local/bin/exsiem-update" >> /etc/cron.d/exsiem-backup
    fi

    print_success "Monitoring and maintenance setup complete"
}

# Display final information
display_completion() {
    SERVER_IP=$(ip route get 8.8.8.8 | sed -n '/src/{s/.*src *\([^ ]*\).*/\1/p;q}')
    
    print_success "ExSIEM deployment completed!"
    echo ""
    echo "================================================================"
    echo "                    DEPLOYMENT SUMMARY"
    echo "================================================================"
    echo ""
    
    if [[ -n "$DOMAIN" && "$DEPLOYMENT_MODE" == "production" ]]; then
        echo "🌐 Application URL: https://$DOMAIN"
        echo "🔒 SSL Certificate: Enabled"
    else
        echo "🌐 Application URL: http://$SERVER_IP"
        if [[ "$DEPLOYMENT_MODE" == "production" ]]; then
            echo "⚠️  SSL Certificate: Configure domain and email for HTTPS"
        fi
    fi
    
    echo ""
    echo "📊 Services Status:"
    sudo -u $SERVICE_USER docker compose -f $INSTALL_DIR/deploy/docker-compose.yml ps
    echo ""
    echo "================================================================"
    echo "                     NEXT STEPS"
    echo "================================================================"
    echo ""
    echo "1. Configure Authentication Provider:"
    echo "   - Edit $INSTALL_DIR/.env"
    echo "   - Set OIDC_CLIENT_ID, ISSUER_URL, and OIDC_DOMAINS"
    echo "   - Run: exsiem-update"
    echo ""
    echo "2. Configure AI Models (Optional):"
    echo "   - Add OPENAI_API_KEY to .env file"
    echo "   - Run: exsiem-update"
    echo ""
    echo "3. Configure Email Notifications (Optional):"
    echo "   - Add SENDGRID_API_KEY to .env file"
    echo "   - Run: exsiem-update"
    echo ""
    echo "================================================================"
    echo "                   USEFUL COMMANDS"
    echo "================================================================"
    echo ""
    echo "📱 Management Commands:"
    echo "   exsiem-update           # Update to latest version"
    echo "   exsiem-backup           # Create manual backup"
    echo ""
    echo "🔧 Docker Commands:"
    echo "   cd $INSTALL_DIR && sudo -u $SERVICE_USER docker compose -f deploy/docker-compose.yml logs"
    echo "   cd $INSTALL_DIR && sudo -u $SERVICE_USER docker compose -f deploy/docker-compose.yml restart"
    echo ""
    echo "📋 View Logs:"
    echo "   docker compose -f $INSTALL_DIR/deploy/docker-compose.yml logs -f"
    echo ""
    echo "================================================================"
    echo ""
    print_warning "Remember to:"
    print_warning "1. Configure your authentication provider"
    print_warning "2. Set up monitoring and alerting"
    print_warning "3. Regular backups are scheduled daily at 2 AM"
    print_warning "4. Keep the system updated with security patches"
    echo ""
    print_success "Happy threat hunting! 🛡️"
}

# Main execution
main() {
    echo "================================================================"
    echo "           ExSIEM Quick Deploy"
    echo "================================================================"
    echo ""
    
    parse_args "$@"
    check_requirements
    install_docker
    setup_application
    generate_config
    setup_ssl
    deploy_application
    obtain_ssl_cert
    setup_maintenance
    display_completion
}

# Run main function
main "$@"