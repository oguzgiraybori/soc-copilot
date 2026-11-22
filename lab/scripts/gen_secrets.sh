#!/usr/bin/env bash
# Create the lab's secrets and per-lab key material if they do not exist yet.
# Everything written here is git-ignored (lab/secrets/, lab/build/) (brief §8).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p secrets build/keys

rand() { openssl rand -hex "${1:-16}"; }

if [ ! -f secrets/lab.env ]; then
  # Wazuh API passwords need upper, lower, digit and symbol.
  cat > secrets/lab.env <<EOF
WAZUH_REGISTRATION_PASSWORD=$(rand 16)
WAZUH_API_USER=socapi
WAZUH_API_PASSWORD=Soc.$(rand 10)A1!
CALDERA_RED_PASSWORD=$(rand 12)
CALDERA_BLUE_PASSWORD=$(rand 12)
CALDERA_API_KEY_RED=$(rand 20)
CALDERA_API_KEY_BLUE=$(rand 20)
CALDERA_CRYPT_SALT=$(rand 16)
CALDERA_ENCRYPTION_KEY=$(rand 16)
CALDERA_TUNNEL_PASSWORD=$(rand 12)
CALDERA_FTP_PASSWORD=$(rand 12)
EOF
  chmod 600 secrets/lab.env
  echo "created secrets/lab.env"
fi

set -a; . secrets/lab.env; set +a
printf '%s' "$WAZUH_REGISTRATION_PASSWORD" > secrets/authd.pass

# Caldera config with our credentials (never the defaults, R11.4).
python3 - <<'EOF'
import os, re
src = open("caldera/local.yml.template").read()
out = re.sub(r"\$\{(\w+)\}", lambda m: os.environ[m.group(1)], src)
open("build/caldera-local.yml", "w").write(out)
EOF
chmod 644 build/caldera-local.yml

# SSH key pairs that exist only inside the range (backup job + alice).
for k in backup_ed25519 alice_ed25519; do
  [ -f "build/keys/$k" ] || ssh-keygen -q -t ed25519 -N '' -C "${k%_ed25519}@range" -f "build/keys/$k"
done
chmod 644 build/keys/*.pub
