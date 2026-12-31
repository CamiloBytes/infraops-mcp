import type { LinuxHardeningInventory } from "../interfaces/server-connector.js";

export const LINUX_HARDENING_INVENTORY_COMMAND = [
  "printf '==UID0==\\n'",
  "awk -F: '$3 == 0 { print $1 }' /etc/passwd 2>/dev/null | head -n 20",
  "printf '==SUDO==\\n'",
  "(ls -1 /etc/sudoers.d 2>/dev/null; grep -hE '^[^#].*(NOPASSWD|ALL[[:space:]]*=)' /etc/sudoers /etc/sudoers.d/* 2>/dev/null | head -n 30) | head -n 50",
  "printf '==SSH==\\n'",
  "(sudo -n /usr/local/sbin/infraops-ssh-helper directives 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null) | grep -E '^(permitrootlogin|passwordauthentication|pubkeyauthentication|x11forwarding|maxauthtries|permitemptypasswords) ' | head -n 20 || true",
  "printf '==SUID==\\n'",
  "find /usr /bin /sbin /opt -xdev -perm /6000 -type f 2>/dev/null | head -n 100",
  "printf '==PAM==\\n'",
  "ls -1 /etc/pam.d 2>/dev/null | head -n 100",
  "printf '==LOGIN==\\n'",
  "grep -hE '^(UMASK|PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE|ENCRYPT_METHOD)' /etc/login.defs 2>/dev/null | head -n 20",
  "printf '==FILES==\\n'",
  "stat -c '%a|%U|%G|%n' /etc/shadow /etc/passwd /etc/ssh/sshd_config /etc/sudoers 2>/dev/null || true",
  "printf '==SERVICES==\\n'",
  "for s in fail2ban auditd apparmor ufw; do systemctl is-active --quiet \"$s\" 2>/dev/null && echo \"$s=1\" || echo \"$s=0\"; done",
  "if command -v getenforce >/dev/null 2>&1; then m=$(getenforce 2>/dev/null | tr '[:upper:]' '[:lower:]'); [ \"$m\" = enforcing ] || [ \"$m\" = permissive ] && echo selinux=1 || echo selinux=0; else echo selinux=0; fi",
].join("; ");

export function parseLinuxHardeningInventory(raw: string): LinuxHardeningInventory {
  const inventory: LinuxHardeningInventory = {
    supported: true,
    uidZeroUsers: [],
    sudoersFiles: [],
    ssh: { permitRootLogin: null, passwordAuthentication: null, pubkeyAuthentication: null, x11Forwarding: null, maxAuthTries: null, permitEmptyPasswords: null },
    suidFiles: [],
    pamServices: [],
    loginDefs: { umask: null, passMaxDays: null, passMinDays: null, passWarnAge: null, encryptMethod: null },
    fileModes: [],
    securityServices: { fail2ban: false, auditd: false, apparmor: false, selinux: false, ufw: false },
  };
  let section = "";
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (/^==(?:UID0|SUDO|SSH|SUID|PAM|LOGIN|FILES|SERVICES)==$/.test(trimmed)) {
      section = trimmed.slice(2, -2);
      continue;
    }
    if (!trimmed) continue;
    if (section === "UID0") {
      if (/^[a-z_][a-z0-9_-]{0,63}$/.test(trimmed) && inventory.uidZeroUsers.length < 20) inventory.uidZeroUsers.push(trimmed);
    } else if (section === "SUDO") {
      if (trimmed.startsWith("/") && inventory.sudoersFiles.length < 50) inventory.sudoersFiles.push(trimmed);
      else if (trimmed.length <= 300 && inventory.sudoersFiles.length < 50) inventory.sudoersFiles.push(trimmed);
    } else if (section === "SSH") {
      const [key, ...rest] = trimmed.split(/\s+/);
      const value = rest.join(" ").slice(0, 80) || null;
      if (key === "permitrootlogin") inventory.ssh.permitRootLogin = value;
      else if (key === "passwordauthentication") inventory.ssh.passwordAuthentication = value;
      else if (key === "pubkeyauthentication") inventory.ssh.pubkeyAuthentication = value;
      else if (key === "x11forwarding") inventory.ssh.x11Forwarding = value;
      else if (key === "maxauthtries") inventory.ssh.maxAuthTries = value;
      else if (key === "permitemptypasswords") inventory.ssh.permitEmptyPasswords = value;
    } else if (section === "SUID") {
      if (trimmed.startsWith("/") && inventory.suidFiles.length < 100) inventory.suidFiles.push(trimmed);
    } else if (section === "PAM") {
      if (/^[a-z0-9_.-]{1,64}$/i.test(trimmed) && inventory.pamServices.length < 100) inventory.pamServices.push(trimmed);
    } else if (section === "LOGIN") {
      const [key, ...rest] = trimmed.split(/\s+/);
      const value = rest.join(" ").slice(0, 40) || null;
      if (key === "UMASK") inventory.loginDefs.umask = value;
      else if (key === "PASS_MAX_DAYS") inventory.loginDefs.passMaxDays = value;
      else if (key === "PASS_MIN_DAYS") inventory.loginDefs.passMinDays = value;
      else if (key === "PASS_WARN_AGE") inventory.loginDefs.passWarnAge = value;
      else if (key === "ENCRYPT_METHOD") inventory.loginDefs.encryptMethod = value;
    } else if (section === "FILES") {
      const [mode, owner, group, path] = trimmed.split("|");
      if (mode && owner && group && path?.startsWith("/") && inventory.fileModes.length < 20) inventory.fileModes.push({ path, mode, owner, group });
    } else if (section === "SERVICES") {
      const [key, value] = trimmed.split("=");
      if (value === "1" && key === "fail2ban") inventory.securityServices.fail2ban = true;
      else if (value === "1" && key === "auditd") inventory.securityServices.auditd = true;
      else if (value === "1" && key === "apparmor") inventory.securityServices.apparmor = true;
      else if (value === "1" && key === "ufw") inventory.securityServices.ufw = true;
      else if (value === "1" && key === "selinux") inventory.securityServices.selinux = true;
    }
  }
  return inventory;
}
