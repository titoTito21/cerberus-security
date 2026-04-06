#!/bin/bash
# ============================================================================
# Cerberus Security - Installation Script
#
# Installs Cerberus Security daemon on any Linux server.
# Supports: Ubuntu/Debian, CentOS/RHEL/Fedora, Arch Linux
#
# Usage:
#   curl -sSL https://raw.githubusercontent.com/titosoft/cerberus-security/main/scripts/install.sh | sudo bash
#   or:
#   sudo bash install.sh
#
# Options:
#   --uninstall    Remove Cerberus Security
#   --update       Update to latest version
# ============================================================================

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

INSTALL_DIR="/opt/cerberus-security"
CONFIG_DIR="/etc/cerberus"
LOG_DIR="/var/log/cerberus"
RUN_DIR="/var/run/cerberus"
BIN_DIR="/usr/local/bin"
SYSTEMD_DIR="/etc/systemd/system"
REPO_URL="https://github.com/titosoft/cerberus-security.git"

echo -e "${CYAN}"
echo "  ======================================"
echo "   Cerberus Security - Installer"
echo "  ======================================"
echo -e "${NC}"

# Check root
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}Error: This script must be run as root (sudo)${NC}"
    exit 1
fi

# Detect OS
detect_os() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        OS=$ID
        OS_VERSION=$VERSION_ID
    elif [ -f /etc/redhat-release ]; then
        OS="centos"
    else
        OS="unknown"
    fi
    echo -e "  Detected OS: ${GREEN}$OS $OS_VERSION${NC}"
}

# Install Python 3 if needed
install_python() {
    if command -v python3 &>/dev/null; then
        PYTHON_VERSION=$(python3 --version 2>&1)
        echo -e "  Python: ${GREEN}$PYTHON_VERSION${NC}"
        return
    fi

    echo -e "${YELLOW}  Installing Python 3...${NC}"
    case $OS in
        ubuntu|debian)
            apt-get update -qq
            apt-get install -y -qq python3 python3-pip
            ;;
        centos|rhel|fedora|rocky|alma)
            if command -v dnf &>/dev/null; then
                dnf install -y -q python3 python3-pip
            else
                yum install -y -q python3 python3-pip
            fi
            ;;
        arch|manjaro)
            pacman -S --noconfirm python python-pip
            ;;
        *)
            echo -e "${RED}  Cannot install Python on unknown OS. Install Python 3 manually.${NC}"
            exit 1
            ;;
    esac
}

# Install git if needed
install_git() {
    if command -v git &>/dev/null; then
        return
    fi

    echo -e "${YELLOW}  Installing git...${NC}"
    case $OS in
        ubuntu|debian)
            apt-get install -y -qq git
            ;;
        centos|rhel|fedora|rocky|alma)
            if command -v dnf &>/dev/null; then
                dnf install -y -q git
            else
                yum install -y -q git
            fi
            ;;
        arch|manjaro)
            pacman -S --noconfirm git
            ;;
    esac
}

# Detect firewall
detect_firewall() {
    if command -v nft &>/dev/null; then
        echo -e "  Firewall: ${GREEN}nftables${NC}"
        FW_BACKEND="nftables"
    elif command -v ufw &>/dev/null; then
        if ufw status 2>/dev/null | grep -q "Status: active"; then
            echo -e "  Firewall: ${GREEN}ufw (active)${NC}"
            FW_BACKEND="ufw"
        else
            echo -e "  Firewall: ${YELLOW}ufw (inactive)${NC}"
            FW_BACKEND="ufw"
        fi
    elif command -v iptables &>/dev/null; then
        echo -e "  Firewall: ${GREEN}iptables${NC}"
        FW_BACKEND="iptables"
    else
        echo -e "  Firewall: ${YELLOW}none detected${NC}"
        FW_BACKEND="auto"
    fi
}

# Detect SSH port
detect_ssh_port() {
    SSH_PORT=$(grep -E "^Port " /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
    if [ -z "$SSH_PORT" ]; then
        SSH_PORT=22
    fi
    echo -e "  SSH port: ${GREEN}$SSH_PORT${NC}"

    # Suggest honeypot port
    if [ "$SSH_PORT" = "22" ]; then
        echo -e "  ${YELLOW}Recommendation: Move real SSH to a non-standard port"
        echo -e "  and set honeypot to port 22 for maximum effectiveness${NC}"
        HONEYPOT_PORT=2222
    else
        HONEYPOT_PORT=22
    fi
    echo -e "  Honeypot port: ${GREEN}$HONEYPOT_PORT${NC}"
}

# Main install
install() {
    detect_os
    install_python
    install_git
    detect_firewall
    detect_ssh_port

    echo ""
    echo -e "${CYAN}  Installing Cerberus Security...${NC}"

    # Create directories
    mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$LOG_DIR" "$RUN_DIR"

    # Clone or update repo
    if [ -d "$INSTALL_DIR/.git" ]; then
        echo "  Updating from git..."
        cd "$INSTALL_DIR"
        git pull --quiet
    else
        echo "  Cloning repository..."
        git clone --quiet "$REPO_URL" "$INSTALL_DIR"
    fi

    # Install Python package
    echo "  Installing Python package..."
    cd "$INSTALL_DIR"
    pip3 install -e . --quiet 2>/dev/null || pip3 install . --quiet

    # Create config if not exists
    if [ ! -f "$CONFIG_DIR/cerberus.conf" ]; then
        echo "  Creating default config..."
        cp "$INSTALL_DIR/config/cerberus.conf.example" "$CONFIG_DIR/cerberus.conf"
        # Apply detected settings
        sed -i "s/^port = 2222/port = $HONEYPOT_PORT/" "$CONFIG_DIR/cerberus.conf"
        sed -i "s/^backend = auto/backend = $FW_BACKEND/" "$CONFIG_DIR/cerberus.conf"
    else
        echo -e "  ${GREEN}Config exists, not overwriting${NC}"
    fi

    # Symlink binaries
    ln -sf "$INSTALL_DIR/cerberus-daemon.py" "$BIN_DIR/cerberus-daemon"
    ln -sf "$INSTALL_DIR/cerberus-ctl" "$BIN_DIR/cerberus-ctl"
    chmod +x "$BIN_DIR/cerberus-daemon" "$BIN_DIR/cerberus-ctl"
    chmod +x "$INSTALL_DIR/cerberus-daemon.py" "$INSTALL_DIR/cerberus-ctl"

    # Install systemd services
    echo "  Installing systemd services..."
    cp "$INSTALL_DIR/systemd/cerberus-daemon.service" "$SYSTEMD_DIR/"
    systemctl daemon-reload

    # Setup log rotation
    cat > /etc/logrotate.d/cerberus << 'LOGROTATE'
/var/log/cerberus/*.log {
    daily
    rotate 30
    compress
    delaycompress
    missingok
    notifempty
    create 0640 root root
    postrotate
        systemctl reload cerberus-daemon 2>/dev/null || true
    endscript
}
LOGROTATE

    echo ""
    echo -e "${GREEN}  ======================================"
    echo -e "   Cerberus Security installed!"
    echo -e "  ======================================${NC}"
    echo ""
    echo "  Config:     $CONFIG_DIR/cerberus.conf"
    echo "  Logs:       $LOG_DIR/"
    echo "  Daemon:     cerberus-daemon"
    echo "  CLI:        cerberus-ctl"
    echo ""
    echo "  Quick start:"
    echo "    1. Edit config:          nano $CONFIG_DIR/cerberus.conf"
    echo "    2. Start daemon:         systemctl start cerberus-daemon"
    echo "    3. Enable on boot:       systemctl enable cerberus-daemon"
    echo "    4. Check status:         cerberus-ctl status"
    echo "    5. Run self-test:        cerberus-ctl test"
    echo ""
}

# Uninstall
uninstall() {
    echo -e "${YELLOW}  Uninstalling Cerberus Security...${NC}"

    systemctl stop cerberus-daemon 2>/dev/null || true
    systemctl disable cerberus-daemon 2>/dev/null || true

    rm -f "$SYSTEMD_DIR/cerberus-daemon.service"
    rm -f "$SYSTEMD_DIR/cerberus-honeypot.service"
    systemctl daemon-reload

    rm -f "$BIN_DIR/cerberus-daemon"
    rm -f "$BIN_DIR/cerberus-ctl"
    rm -f /etc/logrotate.d/cerberus

    pip3 uninstall -y cerberus-security 2>/dev/null || true

    echo ""
    echo -e "  ${GREEN}Cerberus Security uninstalled${NC}"
    echo "  Config preserved at: $CONFIG_DIR/"
    echo "  Logs preserved at: $LOG_DIR/"
    echo "  To remove all data: rm -rf $CONFIG_DIR $LOG_DIR $INSTALL_DIR"
}

# Update
update() {
    echo -e "${CYAN}  Updating Cerberus Security...${NC}"
    if [ -d "$INSTALL_DIR/.git" ]; then
        cd "$INSTALL_DIR"
        git pull --quiet
        pip3 install -e . --quiet 2>/dev/null || pip3 install . --quiet
        systemctl restart cerberus-daemon 2>/dev/null || true
        echo -e "  ${GREEN}Updated and restarted${NC}"
    else
        echo -e "  ${YELLOW}Not a git install, running full install...${NC}"
        install
    fi
}

# Handle arguments
case "${1:-}" in
    --uninstall)
        uninstall
        ;;
    --update)
        update
        ;;
    *)
        install
        ;;
esac
