#!/bin/bash

# ExSIEM - Ubuntu System Optimization Script
# Optimize Ubuntu server for cybersecurity workloads and MSSP operations

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

print_info() { echo -e "${BLUE}[INFO]${NC} $1"; }
print_success() { echo -e "${GREEN}[SUCCESS]${NC} $1"; }
print_warning() { echo -e "${YELLOW}[WARNING]${NC} $1"; }
print_error() { echo -e "${RED}[ERROR]${NC} $1"; }

# Check root privileges
check_root() {
    if [[ $EUID -ne 0 ]]; then
        print_error "This script requires root privileges"
        echo "Run with: sudo bash ubuntu-optimization.sh"
        exit 1
    fi
}

# System hardening for cybersecurity workloads
harden_system() {
    print_info "Applying security hardening..."

    # Update package lists
    apt update

    # Install security tools
    apt install -y \
        fail2ban \
        ufw \
        unattended-upgrades \
        aide \
        rkhunter \
        chkrootkit \
        lynis \
        htop \
        iotop \
        nethogs \
        tcpdump \
        nmap \
        curl \
        wget \
        git

    # Configure firewall
    print_info "Configuring UFW firewall..."
    ufw --force reset
    ufw default deny incoming
    ufw default allow outgoing
    
    # Allow SSH (be careful with remote connections)
    ufw allow ssh
    
    # Allow HTTP and HTTPS for web services
    ufw allow 80
    ufw allow 443
    
    # Enable firewall
    ufw --force enable

    print_success "UFW firewall configured"

    # Configure fail2ban
    print_info "Configuring fail2ban..."
    
    cat > /etc/fail2ban/jail.local << 'EOF'
[DEFAULT]
# Ban time in seconds (1 hour)
bantime = 3600

# Find time window (10 minutes)
findtime = 600

# Max retry attempts
maxretry = 5

# Email configuration for alerts
destemail = admin@localhost
action = %(action_mwl)s

[sshd]
enabled = true
port = ssh
logpath = /var/log/auth.log
maxretry = 3

[nginx-http-auth]
enabled = true
port = http,https
logpath = /var/log/nginx/error.log

[nginx-limit-req]
enabled = true
port = http,https
logpath = /var/log/nginx/error.log
maxretry = 10

[recidive]
enabled = true
logpath = /var/log/fail2ban.log
action = %(action_mwl)s
bantime = 86400
findtime = 86400
maxretry = 5
EOF

    systemctl enable fail2ban
    systemctl start fail2ban
    print_success "Fail2ban configured"

    # Configure automatic security updates
    print_info "Configuring automatic security updates..."
    
    cat > /etc/apt/apt.conf.d/20auto-upgrades << 'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Unattended-Upgrade "1";
EOF

    cat > /etc/apt/apt.conf.d/50unattended-upgrades << 'EOF'
Unattended-Upgrade::Allowed-Origins {
    "${distro_id}:${distro_codename}";
    "${distro_id}:${distro_codename}-security";
    "${distro_id}ESMApps:${distro_codename}-apps-security";
    "${distro_id}ESM:${distro_codename}-infra-security";
};

Unattended-Upgrade::Package-Blacklist {
};

Unattended-Upgrade::DevRelease "false";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-New-Unused-Dependencies "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Automatic-Reboot-Time "02:00";
EOF

    systemctl enable unattended-upgrades
    print_success "Automatic security updates configured"
}

# Optimize system performance for cybersecurity workloads
optimize_performance() {
    print_info "Optimizing system performance..."

    # Increase file descriptor limits
    # Idempotent (every run used to stack another block), and the ExSIEM service
    # user only: a wildcard `hard nproc 4096` capped every other account on the host.
    if ! grep -q '^# ExSIEM optimizations' /etc/security/limits.conf 2>/dev/null; then
        cat >> /etc/security/limits.conf << 'LIMITS'

# ExSIEM optimizations
exsiem soft nofile 65536
exsiem hard nofile 65536
exsiem soft nproc 65536
exsiem hard nproc 65536
LIMITS
    fi

    # Optimize network settings
    # 98-, not 99-: install.sh owns /etc/sysctl.d/99-exsiem.conf with larger
    # values; two scripts writing the same file meant whichever ran last won.
    cat > /etc/sysctl.d/98-exsiem-optimization.conf << 'EOF'
# Network performance optimizations
net.core.somaxconn = 32768
net.core.netdev_max_backlog = 5000
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 65536 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_fastopen = 3

# Security optimizations
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1

# Memory management for high-performance applications
vm.swappiness = 10
vm.dirty_ratio = 15
vm.dirty_background_ratio = 5
vm.vfs_cache_pressure = 50

# File system optimizations
fs.file-max = 2097152
fs.nr_open = 1048576
EOF

    sysctl -p /etc/sysctl.d/99-exsiem.conf
    print_success "System performance optimized"

    # Configure log rotation for cybersecurity logs
    cat > /etc/logrotate.d/exsiem << 'EOF'
/var/log/exsiem/*.log {
    daily
    missingok
    rotate 90
    compress
    delaycompress
    notifempty
    create 0644 exsiem exsiem
    postrotate
        /bin/systemctl reload exsiem 2>/dev/null || true
    endscript
}

/var/log/nginx/*.log {
    daily
    missingok
    rotate 52
    compress
    delaycompress
    notifempty
    sharedscripts
    postrotate
        /bin/systemctl reload nginx 2>/dev/null || true
    endscript
}
EOF

    print_success "Log rotation configured"
}

# Install and configure monitoring tools
setup_monitoring() {
    print_info "Setting up system monitoring..."

    # Install monitoring tools
    apt install -y \
        prometheus-node-exporter \
        collectd \
        htop \
        iotop \
        nethogs \
        iftop

    # Configure node exporter
    systemctl enable prometheus-node-exporter
    systemctl start prometheus-node-exporter

    # Create monitoring script
    cat > /usr/local/bin/system-health-check << 'EOF'
#!/bin/bash

# System health check for ExSIEM
echo "=== System Health Check - $(date) ==="

# CPU usage
echo "CPU Usage:"
top -bn1 | grep "Cpu(s)" | awk '{print $2}' | cut -d'%' -f1

# Memory usage
echo "Memory Usage:"
free -m | awk 'NR==2{printf "%.2f%%\n", $3*100/$2 }'

# Disk usage
echo "Disk Usage:"
df -h | awk '$NF=="/"{printf "%s\n", $5}'

# Network connections
echo "Active Connections:"
netstat -an | grep ESTABLISHED | wc -l

# Load average
echo "Load Average:"
uptime | awk -F'load average:' '{ print $2 }'

# Docker containers (if running)
if command -v docker &> /dev/null; then
    echo "Docker Containers:"
    docker ps --format "table {{.Names}}\t{{.Status}}"
fi

# Fail2ban status
if systemctl is-active --quiet fail2ban; then
    echo "Fail2ban Bans:"
    fail2ban-client status | grep "Number of jail:" || echo "No active jails"
fi

echo "=== End Health Check ==="
EOF

    chmod +x /usr/local/bin/system-health-check

    # Schedule hourly health checks
    echo "0 * * * * root /usr/local/bin/system-health-check >> /var/log/system-health.log" > /etc/cron.d/system-health

    print_success "System monitoring configured"
}

# Configure timezone and NTP
configure_time() {
    print_info "Configuring system time..."

    # Install NTP
    apt install -y chrony

    # Configure timezone (set to UTC for servers)
    timedatectl set-timezone UTC

    # Enable time synchronization
    systemctl enable chrony
    systemctl start chrony

    print_success "System time configured"
}

# Create MSSP-specific directory structure
create_mssp_structure() {
    print_info "Creating MSSP directory structure..."

    # Create directories for MSSP operations
    mkdir -p /opt/{exsiem,backups,scripts,logs,certificates}
    mkdir -p /var/log/exsiem
    mkdir -p /home/exsiem/{scripts,configs,reports}

    # Set appropriate permissions
    chown -R exsiem:exsiem /opt/exsiem /var/log/exsiem /home/exsiem
    # NOT -R 755: that made .env, .pgpass, tls-staging and the cluster node key
    # world-readable (DATABASE_URL, SESSION_SECRET, FIELD_ENCRYPTION_KEY, ...).
    chmod 750 /opt/exsiem
    for _secret in /opt/exsiem/.env /opt/exsiem/.pgpass; do [[ -f "$_secret" ]] && chmod 600 "$_secret"; done
    chmod -R 750 /var/log/exsiem

    print_success "MSSP directory structure created"
}

# Install Python for AI services
install_python_stack() {
    print_info "Installing Python stack for AI services..."

    # Install Python and pip
    apt install -y \
        python3 \
        python3-pip \
        python3-venv \
        python3-dev \
        build-essential \
        libssl-dev \
        libffi-dev

    # Install common data science libraries
    pip3 install --upgrade pip
    pip3 install \
        numpy \
        pandas \
        scikit-learn \
        requests \
        redis

    print_success "Python stack installed"
}

# Configure swap if needed
configure_swap() {
    print_info "Configuring swap space..."

    # Check current swap
    CURRENT_SWAP=$(free -m | awk '/^Swap:/ {print $2}')
    TOTAL_RAM=$(free -m | awk '/^Mem:/ {print $2}')
    
    if [[ $CURRENT_SWAP -eq 0 ]]; then
        # Create swap file (1GB for systems with <4GB RAM, 2GB for larger systems)
        if [[ $TOTAL_RAM -lt 4096 ]]; then
            SWAP_SIZE="1G"
        else
            SWAP_SIZE="2G"
        fi

        print_info "Creating ${SWAP_SIZE} swap file..."
        
        fallocate -l $SWAP_SIZE /swapfile
        chmod 600 /swapfile
        mkswap /swapfile
        swapon /swapfile
        
        # Make swap permanent
        echo '/swapfile none swap sw 0 0' >> /etc/fstab
        
        print_success "Swap file created and enabled"
    else
        print_info "Swap already configured (${CURRENT_SWAP}MB)"
    fi
}

# Display final summary
display_summary() {
    print_success "Ubuntu optimization completed!"
    echo ""
    echo "================================================================"
    echo "                    OPTIMIZATION SUMMARY"
    echo "================================================================"
    echo ""
    echo "✅ Security Hardening:"
    echo "   - UFW firewall configured and enabled"
    echo "   - Fail2ban installed and configured"
    echo "   - Automatic security updates enabled"
    echo "   - System parameters optimized for security"
    echo ""
    echo "✅ Performance Optimization:"
    echo "   - Network stack optimized for high throughput"
    echo "   - File descriptor limits increased"
    echo "   - Memory management tuned"
    echo "   - Log rotation configured"
    echo ""
    echo "✅ Monitoring & Maintenance:"
    echo "   - System health monitoring enabled"
    echo "   - Node exporter for metrics collection"
    echo "   - Automated health checks scheduled"
    echo ""
    echo "✅ MSSP Infrastructure:"
    echo "   - Directory structure for multi-tenant operations"
    echo "   - Python stack for AI services"
    echo "   - Time synchronization configured"
    echo "   - Swap space optimized"
    echo ""
    echo "================================================================"
    echo "                      NEXT STEPS"
    echo "================================================================"
    echo ""
    echo "🚀 Ready for ExSIEM deployment:"
    echo "   sudo bash scripts/quick-deploy.sh"
    echo ""
    echo "🔧 System maintenance commands:"
    echo "   system-health-check              # Check system health"
    echo "   fail2ban-client status           # Check firewall bans"
    echo "   ufw status                       # Check firewall rules"
    echo ""
    echo "📊 Monitor system performance:"
    echo "   htop                             # Process monitor"
    echo "   iotop                            # I/O monitor"  
    echo "   nethogs                          # Network monitor"
    echo ""
    echo "🔐 Security tools:"
    echo "   lynis audit system              # Security audit"
    echo "   rkhunter --check                # Rootkit scanner"
    echo ""
    echo "================================================================"
    
    print_warning "Important reminders:"
    print_warning "1. Change default SSH port if not already done"
    print_warning "2. Configure proper backup strategy"
    print_warning "3. Set up external monitoring/alerting"
    print_warning "4. Regular security updates and patches"
    print_warning "5. Monitor system logs regularly"
}

# Main execution
main() {
    echo "================================================================"
    echo "               ExSIEM Ubuntu Optimization"
    echo "================================================================"
    echo ""
    print_info "This script will optimize Ubuntu for ExSIEM cybersecurity workloads"
    echo ""
    
    check_root
    harden_system
    optimize_performance
    setup_monitoring
    configure_time
    create_mssp_structure
    install_python_stack
    configure_swap
    
    display_summary
}

# Run main function
main "$@"