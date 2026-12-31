import { createHash } from "node:crypto";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const helpersDir = resolve(repoRoot, "installer", "helpers");
const target = resolve(helpersDir, "infraops-bootstrap-helper");

const names = readdirSync(helpersDir, { withFileTypes: true })
  .filter((entry) => entry.isFile() && entry.name.startsWith("infraops-") && entry.name !== "infraops-bootstrap-helper")
  .map((entry) => entry.name)
  .sort();

const files = names.map((name) => ({ name, content: readFileSync(resolve(helpersDir, name), "utf8") }));
const hash = createHash("sha256").update(files.map((file) => `${file.name}\n${file.content}`).join("\n")).digest("hex");

const embedded = files.map((file) => `  [${file.name}]=${JSON.stringify(Buffer.from(file.content, "utf8").toString("base64"))}`).join("\n");
const list = names.map((name) => `"${name}"`).join(" ");

const helper = `#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

BUNDLE_HASH="${hash}"
HELPERS=(${list})
declare -A HELPER_B64=(
${embedded}
)

fail() { echo "$1" >&2; exit 1; }
valid_profile() { [[ "\${1:-}" == "helpers" || "\${1:-}" == "base" ]]; }
valid_user() { [[ "\${1:-}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; }
require_user() {
  local user="$1" entry uid
  valid_user "$user" || fail "usuario no valido"
  [[ "$user" != "root" ]] || fail "no se permite root"
  entry="$(getent passwd "$user" || true)"
  [[ -n "$entry" ]] || fail "el usuario no existe"
  uid="$(printf '%s' "$entry" | cut -d: -f3)"
  [[ "$uid" =~ ^[0-9]+$ ]] && (( uid >= 1000 )) || fail "no se permite una cuenta del sistema"
}
marker_file() { echo "/var/lib/infraops/bootstrap-\${1}-\${2}.version"; }

install_packages() {
  local manager="" cmd
  if command -v apt-get >/dev/null 2>&1; then manager=apt; elif command -v dnf >/dev/null 2>&1; then manager=dnf; elif command -v yum >/dev/null 2>&1; then manager=yum; elif command -v zypper >/dev/null 2>&1; then manager=zypper; fi
  [[ -n "$manager" ]] || fail "no hay gestor de paquetes soportado"
  local pkgs
  case "$manager" in
    apt) pkgs=(git tar openssl curl ca-certificates acl); DEBIAN_FRONTEND=noninteractive apt-get -y update >/dev/null 2>&1 || fail "apt-get update fallo"; DEBIAN_FRONTEND=noninteractive apt-get -y install "\${pkgs[@]}" >/dev/null 2>&1 || fail "apt-get install fallo" ;;
    dnf) pkgs=(git tar openssl curl ca-certificates policycoreutils acl); dnf -y install "\${pkgs[@]}" >/dev/null 2>&1 || fail "dnf install fallo" ;;
    yum) pkgs=(git tar openssl curl ca-certificates policycoreutils acl); yum -y install "\${pkgs[@]}" >/dev/null 2>&1 || fail "yum install fallo" ;;
    zypper) pkgs=(git tar openssl curl ca-certificates policycoreutils acl); zypper --non-interactive install "\${pkgs[@]}" >/dev/null 2>&1 || fail "zypper install fallo" ;;
  esac
}

install_helpers() {
  local name tmp
  [[ -d /usr/local/sbin ]] || install -d -m 0755 -o root -g root /usr/local/sbin
  for name in "\${HELPERS[@]}"; do
    [[ -n "\${HELPER_B64[$name]:-}" ]] || fail "helper embebido ausente: $name"
    tmp="$(mktemp)"
    printf '%s' "\${HELPER_B64[$name]}" | base64 -d > "$tmp" || { rm -f "$tmp"; fail "no se pudo decodificar $name"; }
    install -m 0755 -o root -g root "$tmp" "/usr/local/sbin/$name"
    rm -f "$tmp"
  done
}

write_sudoers() {
  local user="$1" tmp path
  command -v visudo >/dev/null 2>&1 || fail "visudo no disponible"
  tmp="$(mktemp)"
  trap 'rm -f "$tmp"' EXIT
  {
    echo "# INFRAOPS MANAGED BOOTSTRAP SUDOERS user=\${user}"
    for name in "\${HELPERS[@]}"; do
      echo "\${user} ALL=(root) NOPASSWD: /usr/local/sbin/\${name} *"
    done
    echo "\${user} ALL=(root) NOPASSWD: /usr/local/sbin/infraops-bootstrap-helper *"
    if [[ -x /usr/sbin/sshd ]]; then
      echo "\${user} ALL=(root) NOPASSWD: /usr/sbin/sshd -T, /usr/sbin/sshd -t"
    fi
    path="$(command -v systemctl || true)"
    if [[ -n "$path" ]]; then
      echo "\${user} ALL=(root) NOPASSWD: \${path} start *, \${path} stop *, \${path} restart *, \${path} reload *, \${path} enable *, \${path} disable *, \${path} mask *, \${path} unmask *"
    fi
    path="$(command -v sysctl || true)"
    if [[ -n "$path" ]]; then echo "\${user} ALL=(root) NOPASSWD: \${path} -w *"; fi
    for pkgbin in apt-get dnf yum zypper; do
      path="$(command -v "$pkgbin" || true)"
      [[ -n "$path" ]] || continue
      case "$pkgbin" in
        apt-get) echo "\${user} ALL=(root) NOPASSWD: \${path} -y install *, \${path} -y remove *, \${path} -y clean, \${path} -y --only-upgrade install *" ;;
        dnf) echo "\${user} ALL=(root) NOPASSWD: \${path} -y install *, \${path} -y remove *, \${path} -y clean all, \${path} -y upgrade --security" ;;
        yum) echo "\${user} ALL=(root) NOPASSWD: \${path} -y install *, \${path} -y remove *, \${path} -y clean all, \${path} -y update --security" ;;
        zypper) echo "\${user} ALL=(root) NOPASSWD: \${path} --non-interactive install *, \${path} --non-interactive remove *, \${path} --non-interactive clean -a, \${path} --non-interactive patch --category security" ;;
      esac
    done
    for acctbin in useradd userdel usermod passwd groupadd groupdel gpasswd; do
      path="$(command -v "$acctbin" || true)"
      [[ -n "$path" ]] || continue
      case "$acctbin" in
        passwd) echo "\${user} ALL=(root) NOPASSWD: \${path} -S *, \${path} -l *, \${path} -u *" ;;
        usermod) echo "\${user} ALL=(root) NOPASSWD: \${path} -s *" ;;
        useradd) echo "\${user} ALL=(root) NOPASSWD: \${path} -m -s *, \${path} -M -s *" ;;
        userdel) echo "\${user} ALL=(root) NOPASSWD: \${path} *, \${path} -r *" ;;
        gpasswd) echo "\${user} ALL=(root) NOPASSWD: \${path} -a *, \${path} -d *" ;;
        *) echo "\${user} ALL=(root) NOPASSWD: \${path} *" ;;
      esac
    done
    path="$(command -v firewall-cmd || true)"
    if [[ -n "$path" ]]; then
      echo "\${user} ALL=(root) NOPASSWD: \${path} --state, \${path} --list-all, \${path} --permanent --query-port=*, \${path} --permanent --add-port=*, \${path} --permanent --remove-port=*, \${path} --reload"
    fi
    path="$(command -v ufw || true)"
    if [[ -n "$path" ]]; then
      echo "\${user} ALL=(root) NOPASSWD: \${path} status, \${path} status *, \${path} allow *, \${path} delete allow *"
    fi
    for webbin in nginx httpd apache2ctl haproxy caddy; do
      path="$(command -v "$webbin" || true)"
      [[ -n "$path" ]] || continue
      case "$webbin" in
        nginx|httpd) echo "\${user} ALL=(root) NOPASSWD: \${path} -t" ;;
        apache2ctl) echo "\${user} ALL=(root) NOPASSWD: \${path} configtest" ;;
        haproxy) echo "\${user} ALL=(root) NOPASSWD: \${path} -c -f /etc/haproxy/haproxy.cfg" ;;
        caddy) echo "\${user} ALL=(root) NOPASSWD: \${path} validate --config /etc/caddy/Caddyfile" ;;
      esac
    done
  } > "$tmp"
  chmod 0440 "$tmp"
  chown root:root "$tmp"
  visudo -cf "$tmp" >/dev/null 2>&1 || { rm -f "$tmp"; trap - EXIT; fail "sudoers generado invalido"; }
  install -m 0440 -o root -g root "$tmp" "/etc/sudoers.d/infraops-managed-\${user}"
  rm -f "$tmp"
  trap - EXIT
}

case "\${1:-}" in
  state)
    profile="\${2:-}"; user="\${3:-}"
    valid_profile "$profile" || fail "perfil no valido"
    require_user "$user"
    marker="$(marker_file "$profile" "$user")"
    if [[ -f "$marker" && "$(cat "$marker" 2>/dev/null || true)" == "$BUNDLE_HASH" ]]; then echo "1|1|\${BUNDLE_HASH}"; else echo "1|0|\${BUNDLE_HASH}"; fi
    ;;
  apply)
    profile="\${2:-}"; user="\${3:-}"
    valid_profile "$profile" || fail "perfil no valido"
    require_user "$user"
    case "$profile" in
      base)
        install_packages
        install_helpers
        write_sudoers "$user"
        ;;
      helpers)
        install_helpers
        write_sudoers "$user"
        ;;
    esac
    install -d -m 0755 -o root -g root /var/lib/infraops
    marker="$(marker_file "$profile" "$user")"
    printf '%s\\n' "$BUNDLE_HASH" > "$marker"
    chmod 0644 "$marker"
    chown root:root "$marker"
    echo "applied|\${profile}|\${BUNDLE_HASH}"
    ;;
  *) fail "accion no valida" ;;
esac
`;

writeFileSync(target, helper, "utf8");
console.log(`generated ${target} with ${names.length} helpers, hash ${hash}`);
