#!/usr/bin/env bash
# One-time VPS provisioning for the SOC Copilot lab (R11).
# Idempotent: safe to run again. Run as the lab user (needs passwordless sudo):
#   scp lab/vps/provision.sh soc@<vps>:/tmp/ && ssh soc@<vps> 'bash /tmp/provision.sh'
#
# What it does
#   1. SSH hardening: key-only login, no root login            (R11.2)
#   2. Host firewall (ufw): inbound only SSH                    (R11.2)
#      NOTE: Docker-published ports bypass ufw, so every container port is
#      additionally published on 127.0.0.1 only (see lab/docker-compose.yml, R11.3).
#   3. Docker Engine + compose plugin from Docker's official apt repository
#   4. A 4 GB swap file as an OOM safety net (memory is still measured, R1.5)
#   5. A bare git repo so the laptop can `git push vps dev` over SSH; a
#      post-receive hook checks the code out into ~/soc-copilot
set -euo pipefail

LAB_USER="${LAB_USER:-$(id -un)}"
export DEBIAN_FRONTEND=noninteractive

echo "==> [1/5] SSH hardening"
sudo tee /etc/ssh/sshd_config.d/99-soc-hardening.conf >/dev/null <<'EOF'
# SOC Copilot lab: key-based login only (R11.2)
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
PubkeyAuthentication yes
X11Forwarding no
EOF
sudo sshd -t
sudo systemctl reload ssh

echo "==> [2/5] Base packages + ufw"
sudo apt-get update -y
sudo apt-get install -y ca-certificates curl gnupg ufw jq git make python3-venv python3-pip htop
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp comment 'SSH only (R11.2)'
sudo ufw --force enable
sudo ufw status verbose

echo "==> [3/5] Docker Engine"
if ! command -v docker >/dev/null 2>&1; then
  sudo install -m 0755 -d /etc/apt/keyrings
  sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  sudo chmod a+r /etc/apt/keyrings/docker.asc
  . /etc/os-release
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
    | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
  sudo apt-get update -y
  sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
sudo usermod -aG docker "$LAB_USER"
# Keep container logs bounded so a long lab run cannot fill the disk.
# MTU 1460: Google Cloud's VPC MTU. Docker's default 1500 makes larger packets
# from containers vanish, so downloads inside image builds hang (problem P1).
sudo tee /etc/docker/daemon.json >/dev/null <<'EOF'
{
  "mtu": 1460,
  "log-driver": "json-file",
  "log-opts": { "max-size": "20m", "max-file": "3" }
}
EOF
sudo systemctl enable --now docker
sudo systemctl restart docker

echo "==> [4/5] Swap file"
if ! swapon --show | grep -q /swapfile; then
  sudo fallocate -l 4G /swapfile
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile
  sudo swapon /swapfile
  grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
fi
# Prefer RAM; swap is only a safety net.
echo 'vm.swappiness=10' | sudo tee /etc/sysctl.d/99-soc-swappiness.conf >/dev/null
sudo sysctl --system >/dev/null

echo "==> [5/5] Bare git repo for code pushes from the laptop"
BARE="$HOME/soc-copilot.git"
WORK="$HOME/soc-copilot"
if [ ! -d "$BARE" ]; then
  git init --bare "$BARE"
fi
mkdir -p "$WORK"
cat > "$BARE/hooks/post-receive" <<EOF
#!/usr/bin/env bash
# Check out whatever branch was pushed into the working tree (~/soc-copilot).
while read -r oldrev newrev ref; do
  branch="\${ref#refs/heads/}"
  git --work-tree="$WORK" --git-dir="$BARE" checkout -f "\$branch"
  echo "deployed \$branch -> $WORK"
done
EOF
chmod +x "$BARE/hooks/post-receive"

echo "==> Done. Listening sockets:"
sudo ss -tulpn
