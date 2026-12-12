#!/usr/bin/env bash
#logged everything to /root/report-bak/

set -u

if [[ $EUID -ne 0 ]]; then
  echo "your not in root tranny:  sudo bash $0"
  exit 1
fi

TS=$(date +%Y%m%d-%H%M%S)
REPORT_DIR="/root/report-bak"
BACKUP_DIR="$REPORT_DIR/backups"
LOG="$REPORT_DIR/script.log"
mkdir -p "$BACKUP_DIR"
exec > >(tee -a "$LOG") 2>&1
echo; echo "########## started $TS ##########"

ADMIN_USER="${SUDO_USER:-}"
[[ $ADMIN_USER == root ]] && ADMIN_USER=""

export DEBIAN_FRONTEND=noninteractive

# backs up a file or directory
backup() {
  [[ -e "$1" && ! -e "$BACKUP_DIR$1" ]] && cp -a --parents "$1" "$BACKUP_DIR/"
}

has_password() {
  local h
  h=$(awk -F: -v u="$1" '$1 == u {print $2}' /etc/shadow)
  [[ -n $h && $h != '!'* && $h != '*'* ]]
}

apt-get update
apt-get install -y ufw rkhunter chkrootkit libpam-pwquality || \
echo "!! Package install failed - check /etc/apt/sources.list for tampering"
SSH_PORT=$(sshd -T 2>/dev/null | awk '/^port /{print $2; exit}')
SSH_PORT=${SSH_PORT:-22}
echo "Detected SSH port: $SSH_PORT"

ufw default deny incoming
ufw default allow outgoing
ufw allow "${SSH_PORT}/tcp"
ufw logging on
ufw --force enable
systemctl enable ufw
echo "Current rules (review for anything suspicious left over):"
ufw status verbose
SSHD=/etc/ssh/sshd_config
DROPIN_DIR=/etc/ssh/sshd_config.d
DROPIN=$DROPIN_DIR/00-hardening.conf
SSH_OPTS=(
  "PermitRootLogin no"
  "PermitEmptyPasswords no"
  "MaxAuthTries 3"
  "X11Forwarding no"
  "LoginGraceTime 60"
  "ClientAliveInterval 300"
  "ClientAliveCountMax 2"
  "HostbasedAuthentication no"
  "IgnoreRhosts yes"
  "PermitUserEnvironment no"
)

if [[ -f $SSHD ]]; then
  backup "$SSHD"
  mkdir -p "$DROPIN_DIR"
  for f in "$DROPIN_DIR"/*.conf; do [[ -f $f ]] && backup "$f"; done

  grep -qE '^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf' "$SSHD" || \
    sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' "$SSHD"

  : > "$DROPIN"
  for opt in "${SSH_OPTS[@]}"; do
    key=${opt%% *}
    sed -i -E "s/^\s*#?\s*${key}\s.*/${opt}/I" "$SSHD"
    for f in "$DROPIN_DIR"/*.conf; do
      [[ -f $f && $f != "$DROPIN" ]] && sed -i -E "s/^\s*${key}\s.*/${opt}/I" "$f"
    done
    echo "$opt" >> "$DROPIN"
  done
  if sshd -t; then
    systemctl restart ssh 2>/dev/null || systemctl restart sshd
    echo "Effective settings:"
    sshd -T 2>/dev/null | grep -iE '^(permitrootlogin|permitemptypasswords|maxauthtries|x11forwarding|logingracetime|clientaliveinterval|clientalivecountmax|hostbasedauthentication|ignorerhosts|permituserenvironment) '
  else
    echo "!! sshd config test FAILED - restoring backups"
    rm -f "$DROPIN"
    cp -a "$BACKUP_DIR$SSHD" "$SSHD"
    [[ -d $BACKUP_DIR$DROPIN_DIR ]] && cp -a "$BACKUP_DIR$DROPIN_DIR/." "$DROPIN_DIR/"
  fi
else
  echo "install ssh idiot ($SSHD missing) - skipping"
fi

SKIP_NULLOK=0
EMPTY=$(awk -F: '($2 == "") {print $1}' /etc/shadow)
if [[ -n $EMPTY ]]; then
  echo "$EMPTY" > "$REPORT_DIR/empty-passwords.txt"
  for u in $EMPTY; do
    if [[ $u == root ]]; then
      echo "root has an empty password - handled in the root lock step"
    elif [[ $u == "$ADMIN_USER" ]]; then
      echo "!! Your own account ($u) has an empty password - NOT locking it."
      echo "   Set one with: passwd $u   (then re-run this script)"
      SKIP_NULLOK=1
    else
      passwd -l "$u" >/dev/null && echo "Locked $u (set a real password with: passwd $u)"
    fi
  done
else
  echo "none found."
fi

USABLE_ADMINS=""
for u in $(getent group sudo | cut -d: -f4 | tr ',' ' '); do
  has_password "$u" && USABLE_ADMINS+="$u "
done
if [[ -n $USABLE_ADMINS ]]; then
  passwd -l root >/dev/null && echo "Root password locked."
  echo "Admin accounts with working passwords: $USABLE_ADMINS"
  echo "Get a root shell any time with: sudo -i"
else
  echo "!! No sudo-group user has a working password - NOT locking root."
  has_password root || SKIP_NULLOK=1
fi
backup /etc/login.defs
sed -i 's/PASS_MAX_DAYS.*$/PASS_MAX_DAYS 90/;s/PASS_MIN_DAYS.*$/PASS_MIN_DAYS 10/;s/PASS_WARN_AGE.*$/PASS_WARN_AGE 7/' /etc/login.defs
grep -E '^PASS_(MAX_DAYS|MIN_DAYS|WARN_AGE)' /etc/login.defs


if command -v pam-auth-update >/dev/null; then
  backup /etc/pam.d
  backup /etc/security
  backup /usr/share/pam-configs
  PWQ=/etc/security/pwquality.conf
  touch "$PWQ"
  for kv in "minlen = 12" "ucredit = -1" "lcredit = -1" "dcredit = -1" \
            "ocredit = -1" "difok = 3" "retry = 3"; do
    key=${kv%% *}
    sed -i -E "/^\s*#?\s*${key}\s*=/d" "$PWQ"
    echo "$kv" >> "$PWQ"
  done
  FL=/etc/security/faillock.conf
  touch "$FL"
  sed -i -E '/^\s*#?\s*(deny|fail_interval|unlock_time|even_deny_root|root_unlock_time)\b/d' "$FL"
  printf 'deny = 5\nfail_interval = 900\nunlock_time = 900\n' >> "$FL"
  cat > /usr/share/pam-configs/faillock <<'EOF'
Name: Lock account after failed logins (root exempt)
Default: yes
Priority: 0
Auth-Type: Primary
Auth:
	[default=die] pam_faillock.so authfail
EOF
  cat > /usr/share/pam-configs/faillock_notify <<'EOF'
Name: Reset failed login count on success
Default: yes
Priority: 1024
Auth-Type: Primary
Auth:
	requisite pam_faillock.so preauth
Account-Type: Primary
Account:
	required pam_faillock.so
EOF
  cat > /usr/share/pam-configs/pwhistory <<'EOF'
Name: Remember last 5 passwords
Default: yes
Priority: 1023
Password-Type: Primary
Password:
	requisite pam_pwhistory.so remember=5 use_authtok
EOF
  if [[ $SKIP_NULLOK -eq 0 ]]; then
    sed -i -E 's/\s+nullok(_secure)?\b//g' /usr/share/pam-configs/unix
  else
    echo "!! Keeping nullok for now so you are not locked out (see warnings above)"
  fi
  pam-auth-update --force --enable faillock faillock_notify pwhistory

  if [[ $SKIP_NULLOK -eq 0 ]]; then
    sed -i -E 's/\s+nullok(_secure)?\b//g' /etc/pam.d/common-auth
  fi
  echo "--- common-auth ---";     grep -vE '^\s*(#|$)' /etc/pam.d/common-auth
  echo "--- common-account ---";  grep -vE '^\s*(#|$)' /etc/pam.d/common-account
  echo "--- common-password ---"; grep -vE '^\s*(#|$)' /etc/pam.d/common-password
else
  echo "pam-auth-update not found - skipping PAM changes"
fi

backup /etc/host.conf
touch /etc/host.conf
sed -i -E '/^\s*(multi|nospoof)\b/d' /etc/host.conf
printf 'multi on\nnospoof on\n' >> /etc/host.conf
cat /etc/host.conf

SYSCTL_FILE=/etc/sysctl.d/99-zz-hardening.conf
rm -f /etc/sysctl.d/99-antispoof.conf
cat > "$SYSCTL_FILE" <<'EOF'

net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

net.ipv4.tcp_syncookies = 1
# turn forwarding back on
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0
EOF

KEYS=$(awk -F= '/^[a-z]/ {gsub(/ /, "", $1); print $1}' "$SYSCTL_FILE")
for f in /etc/sysctl.conf /etc/sysctl.d/*.conf; do
  [[ -f $f && $(readlink -f "$f") != "$SYSCTL_FILE" ]] || continue
  for k in $KEYS; do
    kre=${k//./\\.}
    if grep -qE "^\s*${kre}\s*=" "$f"; then
      backup "$(readlink -f "$f")"
      sed -i --follow-symlinks -E "s|^\s*(${kre}\s*=.*)|# disabled by harden.sh: \1|" "$f"
      echo "Disabled conflicting $k in $f"
    fi
  done
done
sysctl --system >/dev/null 2>&1
while IFS='=' read -r k v; do
  k=$(echo "$k" | xargs); v=$(echo "$v" | xargs)
  [[ -z $k || $k == \#* ]] && continue
  cur=$(sysctl -n "$k" 2>/dev/null)
  if [[ $cur == "$v" ]]; then echo "OK  $k = $cur"; else echo "!!  $k is '$cur' (wanted $v)"; fi
done < "$SYSCTL_FILE"

REMOVE=(
  gnome-games kdegames
  john john-data hydra hydra-gtk medusa ncrack ophcrack ophcrack-cli hashcat
  fcrackzip crunch aircrack-ng reaver pixiewps wifite kismet cowpatty
  nmap zenmap masscan nikto sqlmap dsniff ettercap-graphical ettercap-text-only
  ettercap-common yersinia macchanger netdiscover metasploit-framework armitage
  wireshark wireshark-qt wireshark-gtk tshark termshark wireshark-common
  netcat netcat-traditional netcat-openbsd ncat socat
  telnet telnetd rsh-client rsh-server
  aisleriot gnome-mines gnome-sudoku gnome-mahjongg gnome-chess five-or-more
  four-in-a-row hitori iagno lightsoff quadrapassel swell-foop tali gnome-klotski
  gnome-nibbles gnome-robots gnome-taquin gnome-tetravex gnome-2048
  kpat kmines ksudoku freeciv-client-gtk3 freeciv-server minetest supertux
  supertuxkart 0ad wesnoth openarena nethack-console bsdgames pacman4console
  ninvaders moon-buggy freesweep greed sl
)
is_installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; }

SKIPPED=()
for pass in 1 2; do 
  for pkg in "${REMOVE[@]}"; do
    is_installed "$pkg" || continue
    extras=$(apt-get -s purge "$pkg" 2>/dev/null | awk '/^Purg /{print $2}' | grep -vx "$pkg")
    if [[ -n $extras ]]; then
      [[ $pass -eq 2 ]] && SKIPPED+=("$pkg (would also remove: $(echo $extras))")
    else
      apt-get purge -y "$pkg" >/dev/null 2>&1 && echo "Removed $pkg"
    fi
  done
done
if (( ${#SKIPPED[@]} )); then
  echo "skipped because removing gets rid of other packages"
  printf '   %s\n' "${SKIPPED[@]}"
fi
echo "anything left in /usr/games:"
ls -la /usr/games 2>/dev/null || echo "  (empty)"
MEDIA="$REPORT_DIR/media-files.txt"
find / \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap \
          -o -path "$REPORT_DIR" \) -prune -o -type f \( \
  -iname '*.mp3' -o -iname '*.ogg' -o -iname '*.oga' -o -iname '*.wav' \
  -o -iname '*.flac' -o -iname '*.m4a' -o -iname '*.aac' -o -iname '*.wma' \
  -o -iname '*.mp4' -o -iname '*.m4v' -o -iname '*.avi' -o -iname '*.mkv' \
  -o -iname '*.mov' -o -iname '*.wmv' -o -iname '*.flv' -o -iname '*.webm' \
  -o -iname '*.mpg' -o -iname '*.mpeg' \) -print 2>/dev/null > "$MEDIA"
grep -v '^/usr/share/' "$MEDIA" || echo "  none"
echo "sound files in /usr/share: $(grep -c '^/usr/share/' "$MEDIA")"
echo "everything saved to $MEDIA (nothing deleted yet review first)"



rkhunter --update >/dev/null 2>&1 || true
rkhunter --check --sk --rwo > "$REPORT_DIR/rkhunter.txt" 2>&1
cat "$REPORT_DIR/rkhunter.txt"
[[ -s "$REPORT_DIR/rkhunter.txt" ]] || echo "No warnings."

chkrootkit -q > "$REPORT_DIR/chkrootkit.txt" 2>&1
cat "$REPORT_DIR/chkrootkit.txt"
[[ -s "$REPORT_DIR/chkrootkit.txt" ]] || echo "Nothing flagged."

BD="$REPORT_DIR/backdoor-checks.txt"
{
  echo "--- Non-root accounts with UID 0 ---"
  awk -F: '($3 == 0 && $1 != "root") {print $1}' /etc/passwd

  echo; echo "--- Listening ports ---"
  ss -tulpn

  echo; echo "--- netcat / socat style processes ---"
  ps aux | grep -Ei '\b(nc|ncat|netcat|socat)\b' | grep -v grep

  echo; echo "--- System crontab and cron dirs ---"
  cat /etc/crontab 2>/dev/null
  ls -la /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly 2>/dev/null

  echo; echo "--- User crontabs ---"
  for f in /var/spool/cron/crontabs/*; do
    [[ -f $f ]] && { echo "## $f"; cat "$f"; }
  done

  echo; echo "--- authorized_keys files ---"
  find / \( -path /proc -o -path /sys \) -prune -o -name authorized_keys -print 2>/dev/null

  echo; echo "--- /etc/rc.local and /etc/ld.so.preload ---"
  [[ -f /etc/rc.local ]] && cat /etc/rc.local
  [[ -f /etc/ld.so.preload ]] && { echo "ld.so.preload exists:"; cat /etc/ld.so.preload; }

  echo; echo "--- Suspicious PAM lines ---"
  grep -nHE '^\s*[a-z]+\s+sufficient\s+pam_permit\.so|pam_exec\.so' /etc/pam.d/* 2>/dev/null
  echo; echo "--- Enabled services ---"
  systemctl list-unit-files --type=service --state=enabled
} > "$BD" 2>&1
cat "$BD"

SHELL_REPORT="$REPORT_DIR/shell-startup-checks.txt"
FILES=(/etc/bash.bashrc /etc/profile /etc/environment /etc/profile.d/*.sh)
while IFS=: read -r _ _ _ _ _ home _; do
  [[ -d $home ]] || continue
  for f in .bashrc .bash_profile .bash_login .profile .bash_aliases .bash_logout .zshrc; do
    [[ -f $home/$f ]] && FILES+=("$home/$f")
  done
done < /etc/passwd
CMDS='sudo|su|ls|cd|passwd|ssh|apt|apt-get|cat|ps|ss|netstat|grep|find|rm|chmod|chown|useradd|usermod|systemctl|kill'
PATTERN="^\s*alias\s|^\s*(function\s+)?(${CMDS})\s*\(\)|^\s*function\s+(${CMDS})\b|LD_PRELOAD|PROMPT_COMMAND|/dev/(tcp|udp)/|\b(nc|ncat|netcat|socat|curl|wget)\b|^\s*(export\s+)?PATH=|\btrap\b"
NORMAL="alias (ls|dir|vdir|grep|fgrep|egrep)='[a-z]+ --color=auto'|alias (ll|la|l)='ls "
for f in "${FILES[@]}"; do
  [[ -f $f ]] && grep -nHE "$PATTERN" "$f" 2>/dev/null
done | grep -vE "$NORMAL" | sort -u > "$SHELL_REPORT"
if [[ -s $SHELL_REPORT ]]; then
  echo "Review these lines (some PATH lines in /etc/profile are normal):"
  cat "$SHELL_REPORT"
else
  echo "Nothing suspicious found."
fi

echo "Reports and backups here: $REPORT_DIR"
echo "dont close this make sure sudo still works in another terminal instance"
echo "If PAM broke logins, restore it from this terminal with:"
echo "  cp -a $BACKUP_DIR/etc/pam.d/. /etc/pam.d/"
echo "If an account gets locked from failed attempts (clears itself after 15 min):"
echo "  faillock --user USERNAME --reset"
