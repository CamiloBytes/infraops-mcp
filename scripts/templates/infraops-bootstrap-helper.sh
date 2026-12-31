#!/usr/bin/env bash
# INFRAOPS MANAGED BOOTSTRAP
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

BUNDLE_HASH="@@BUNDLE_HASH@@"
HELPERS=(@@HELPERS@@)
# Nombres que existían en el bootstrap anterior a la Opción A; solo esos
# pueden adoptarse como legado durante la primera migración sin estado nuevo.
LEGACY_HELPERS=(
  infraops-access-helper infraops-app-helper infraops-backup-helper
  infraops-cron-helper infraops-fs-helper infraops-httpd-site
  infraops-kernel-helper infraops-log-helper infraops-network-helper
  infraops-nginx-site infraops-power-helper infraops-repo-helper
  infraops-security-helper infraops-storage-helper infraops-tls-helper
  infraops-web-engine infraops-web-site
)
declare -A HELPER_B64=(
@@HELPER_B64@@
)
declare -A HELPER_SHA=(
@@HELPER_SHA@@
)

MANAGED_LIB_ROOT=/usr/local/lib/infraops/helpers
STATE_DIR=/var/lib/infraops/state
BACKUP_ROOT=/var/lib/infraops/backups
SUDOERS_DIR=/etc/sudoers.d
LOCK_FILE=/run/lock/infraops-bootstrap.lock
SUDOERS_HEADER_PREFIX="# INFRAOPS MANAGED SUDOERS"
LEGACY_HEADER_PREFIX="# INFRAOPS MANAGED BOOTSTRAP SUDOERS"
CURRENT_BACKUP=""
BUNDLE_TMP=""
SUDOERS_TMP=""
APPLY_IN_PROGRESS=0
APPLY_OK=0

fail() { echo "$1" >&2; exit 1; }
valid_profile() { [[ "${1:-}" == "helpers" || "${1:-}" == "base" ]]; }
valid_user() { [[ "${1:-}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; }
require_root() { [[ "$(id -u)" == "0" ]] || fail "requiere root"; }

require_user() {
  local user="$1" entry uid
  valid_user "$user" || fail "usuario no valido"
  [[ "$user" != "root" ]] || fail "no se permite root"
  entry="$(getent passwd "$user" || true)"
  [[ -n "$entry" ]] || fail "el usuario no existe"
  uid="$(printf '%s' "$entry" | cut -d: -f3)"
  [[ "$uid" =~ ^[0-9]+$ ]] && (( uid >= 1000 )) || fail "no se permite una cuenta del sistema"
}

sanitize_host() {
  local h
  h="$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo host)"
  h="$(printf '%s' "$h" | tr -c 'A-Za-z0-9_-' '_' | cut -c1-63)"
  [[ -n "$h" ]] || h=host
  printf '%s' "$h"
}

# sudo ignora archivos de sudoers.d que contienen '.' en el nombre; no usar extensión.
sudoers_file_for() { echo "$SUDOERS_DIR/90-infraops-$(sanitize_host)-${1}"; }
legacy_sudoers_file() { echo "$SUDOERS_DIR/infraops-managed-${1}"; }
state_file_for() { echo "$STATE_DIR/bootstrap-${1}.state"; }
marker_file() { echo "$STATE_DIR/bootstrap-${1}-${2}.version"; }
state_get() { grep -m1 "^${2}=" "$1" 2>/dev/null | cut -d= -f2- || true; }

cleanup() {
  if [[ -n "$SUDOERS_TMP" && "$SUDOERS_TMP" == "$SUDOERS_DIR/".infraops-tmp-* ]]; then rm -f "$SUDOERS_TMP"; fi
  if [[ -n "$BUNDLE_TMP" && "$BUNDLE_TMP" == "$MANAGED_LIB_ROOT/.tmp-"* ]]; then rm -rf "$BUNDLE_TMP"; fi
}

on_exit() {
  local rc=$?
  trap - EXIT
  set +e
  if [[ "$APPLY_IN_PROGRESS" == "1" && "$APPLY_OK" != "1" ]]; then
    if [[ -n "$CURRENT_BACKUP" && -d "$CURRENT_BACKUP" ]]; then
      if ! restore_backup_dir "$CURRENT_BACKUP" >/dev/null 2>&1; then
        echo "rollback interno de bootstrap fallo; backup conservado en $CURRENT_BACKUP" >&2
      fi
    fi
  fi
  cleanup
  exit "$rc"
}
trap on_exit EXIT

acquire_lock() {
  command -v flock >/dev/null 2>&1 || fail "flock no disponible"
  install -d -m 0755 -o root -g root /run/lock
  exec 9>"$LOCK_FILE"
  flock -n 9 || fail "otra aplicacion de bootstrap esta en curso"
}

restore_context() {
  local p
  for p in "$@"; do
    [[ -e "$p" || -L "$p" ]] || continue
    if command -v restorecon >/dev/null 2>&1; then
      restorecon -RF "$p" >/dev/null 2>&1 || true
    fi
  done
}

install_packages() {
  local manager="" pkgs
  if command -v apt-get >/dev/null 2>&1; then manager=apt
  elif command -v dnf >/dev/null 2>&1; then manager=dnf
  elif command -v yum >/dev/null 2>&1; then manager=yum
  elif command -v zypper >/dev/null 2>&1; then manager=zypper
  fi
  [[ -n "$manager" ]] || fail "no hay gestor de paquetes soportado"
  case "$manager" in
    apt)
      pkgs=(git tar openssl curl ca-certificates acl)
      DEBIAN_FRONTEND=noninteractive apt-get -y update >/dev/null 2>&1 || fail "apt-get update fallo"
      DEBIAN_FRONTEND=noninteractive apt-get -y install "${pkgs[@]}" >/dev/null 2>&1 || fail "apt-get install fallo"
      ;;
    dnf|yum)
      pkgs=(git tar openssl curl ca-certificates policycoreutils acl)
      "$manager" -y install "${pkgs[@]}" >/dev/null 2>&1 || fail "$manager install fallo"
      ;;
    zypper)
      pkgs=(git tar openssl curl ca-certificates policycoreutils acl)
      zypper --non-interactive install "${pkgs[@]}" >/dev/null 2>&1 || fail "zypper install fallo"
      ;;
  esac
}

legacy_install_present() {
  local f
  for f in /var/lib/infraops/bootstrap-*.version; do
    [[ -f "$f" ]] && return 0
  done
  return 1
}

is_legacy_helper() {
  local name="$1" legacy
  for legacy in "${LEGACY_HELPERS[@]}"; do
    [[ "$legacy" == "$name" ]] && return 0
  done
  return 1
}

detect_conflicts() {
  local user="$1" has_state=0 name p target sha name_lib_ok
  [[ -f "$(state_file_for "$user")" ]] && has_state=1
  if [[ -e /usr/local/lib/infraops || -L /usr/local/lib/infraops ]]; then
    if [[ ! -d /usr/local/lib/infraops || -L /usr/local/lib/infraops ]]; then
      echo "/usr/local/lib/infraops"
    fi
  fi
  if [[ -e "$MANAGED_LIB_ROOT" || -L "$MANAGED_LIB_ROOT" ]]; then
    if [[ ! -d "$MANAGED_LIB_ROOT" || -L "$MANAGED_LIB_ROOT" ]]; then
      echo "$MANAGED_LIB_ROOT"
    fi
  fi
  for name in "${HELPERS[@]}"; do
    p="/usr/local/sbin/$name"
    if [[ -L "$p" ]]; then
      target="$(readlink "$p" 2>/dev/null || true)"
      [[ "$target" == "$MANAGED_LIB_ROOT/"* ]] || echo "$p"
    elif [[ -e "$p" ]]; then
      if [[ -f "$p" ]]; then
        sha="$(sha256sum "$p" 2>/dev/null | awk '{print $1}')"
        if [[ "$sha" == "${HELPER_SHA[$name]}" ]]; then
          :
        elif [[ "$has_state" == "0" ]] && legacy_install_present && is_legacy_helper "$name"; then
          :
        else
          echo "$p"
        fi
      else
        echo "$p"
      fi
    fi
  done
  local target_sudoers legacy
  target_sudoers="$(sudoers_file_for "$user")"
  if [[ -e "$target_sudoers" || -L "$target_sudoers" ]]; then
    if [[ ! -f "$target_sudoers" ]] || ! head -n1 "$target_sudoers" 2>/dev/null | grep -q "^${SUDOERS_HEADER_PREFIX} "; then
      echo "$target_sudoers"
    fi
  fi
  legacy="$(legacy_sudoers_file "$user")"
  if [[ -e "$legacy" || -L "$legacy" ]]; then
    if [[ ! -f "$legacy" ]] || ! head -n1 "$legacy" 2>/dev/null | grep -q "^${LEGACY_HEADER_PREFIX} "; then
      echo "$legacy"
    fi
  fi
}

conflicts_csv() {
  local user="$1" line out=""
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    out+="${out:+,}$line"
  done < <(detect_conflicts "$user")
  printf '%s' "$out"
}

sudoers_content() {
  local user="$1" name
  echo "$SUDOERS_HEADER_PREFIX bundle=$BUNDLE_HASH user=$user"
  echo "$user ALL=(root) NOPASSWD: /usr/local/sbin/infraops-bootstrap-helper *"
  for name in "${HELPERS[@]}"; do
    echo "$user ALL=(root) NOPASSWD: /usr/local/sbin/${name} *"
    echo "$user ALL=(root) NOPASSWD: /usr/local/lib/infraops/helpers/${BUNDLE_HASH}/${name} *"
  done
}

sudoers_hash_expected() {
  sudoers_content "$1" | sha256sum | awk '{print $1}'
}

state_verify() {
  local profile="$1" user="$2" state marker applied_hash state_bundle state_anchor
  local version_dir name p target sha sudoers_file expected_hash actual_hash anchor_file actual_anchor
  state="$(state_file_for "$user")"
  marker="$(marker_file "$profile" "$user")"
  if [[ ! -f "$marker" ]]; then
    echo "not_applied"
    return 0
  fi
  applied_hash="$(tr -d '[:space:]' < "$marker" 2>/dev/null || true)"
  if [[ "$applied_hash" != "$BUNDLE_HASH" ]]; then
    echo "bundle_changed"
    return 0
  fi
  if [[ ! -f "$state" ]]; then
    echo "state_missing"
    return 0
  fi
  state_bundle="$(state_get "$state" bundle_hash)"
  if [[ "$state_bundle" != "$BUNDLE_HASH" ]]; then
    echo "state_drift"
    return 0
  fi
  version_dir="$MANAGED_LIB_ROOT/$BUNDLE_HASH"
  if [[ ! -d "$version_dir" ]]; then
    echo "missing_version"
    return 0
  fi
  for name in "${HELPERS[@]}"; do
    p="/usr/local/sbin/$name"
    [[ -L "$p" ]] || { echo "helper_drift"; return 0; }
    target="$(readlink "$p" 2>/dev/null || true)"
    [[ "$target" == "$version_dir/$name" ]] || { echo "helper_drift"; return 0; }
    [[ -f "$version_dir/$name" ]] || { echo "helper_drift"; return 0; }
    sha="$(sha256sum "$version_dir/$name" 2>/dev/null | awk '{print $1}')"
    [[ "$sha" == "${HELPER_SHA[$name]}" ]] || { echo "helper_drift"; return 0; }
  done
  sudoers_file="$(sudoers_file_for "$user")"
  if [[ ! -f "$sudoers_file" ]]; then
    echo "sudoers_missing"
    return 0
  fi
  if ! head -n1 "$sudoers_file" 2>/dev/null | grep -q "^${SUDOERS_HEADER_PREFIX} "; then
    echo "sudoers_drift"
    return 0
  fi
  expected_hash="$(sudoers_hash_expected "$user")"
  actual_hash="$(sha256sum "$sudoers_file" 2>/dev/null | awk '{print $1}')"
  if [[ "$actual_hash" != "$expected_hash" ]]; then
    echo "sudoers_drift"
    return 0
  fi
  state_anchor="$(state_get "$state" anchor_hash)"
  anchor_file="/usr/local/sbin/infraops-bootstrap-helper"
  if [[ -f "$anchor_file" && -n "$state_anchor" && "$state_anchor" != "-" ]]; then
    actual_anchor="$(sha256sum "$anchor_file" 2>/dev/null | awk '{print $1}')"
    if [[ "$actual_anchor" != "$state_anchor" ]]; then
      echo "anchor_changed"
      return 0
    fi
  fi
  echo "none"
}

emit_state() {
  local profile="$1" user="$2" drift applied applied_hash state sudoers_file sudoers_hash backup_id conflicts
  drift="$(state_verify "$profile" "$user")"
  applied=0
  [[ "$drift" == "none" ]] && applied=1
  state="$(state_file_for "$user")"
  applied_hash="$(state_get "$state" applied_hash)"
  [[ -n "$applied_hash" ]] || applied_hash="-"
  sudoers_file="$(sudoers_file_for "$user")"
  if [[ -f "$sudoers_file" ]]; then
    sudoers_hash="$(sha256sum "$sudoers_file" 2>/dev/null | awk '{print $1}')"
  else
    sudoers_hash="-"
  fi
  backup_id="$(state_get "$state" backup_id)"
  [[ -n "$backup_id" ]] || backup_id="-"
  conflicts="$(conflicts_csv "$user")"
  [[ -n "$conflicts" ]] || conflicts="-"
  printf '1|%s|%s|%s|%s|%s|%s|%s|%s\n' "$applied" "$drift" "$BUNDLE_HASH" "$applied_hash" "$sudoers_file" "$sudoers_hash" "$backup_id" "$conflicts"
}

backup_paths() {
  local user="$1" name
  echo "/usr/local/lib/infraops"
  for name in "${HELPERS[@]}"; do
    echo "/usr/local/sbin/$name"
  done
  echo "$(sudoers_file_for "$user")"
  echo "$(legacy_sudoers_file "$user")"
  echo "$(state_file_for "$user")"
  echo "$(marker_file "helpers" "$user")"
  echo "$(marker_file "base" "$user")"
}

create_backup() {
  local user="$1" backup_id="$2" dir p dest existed
  dir="$BACKUP_ROOT/$backup_id"
  install -d -m 0700 -o root -g root "$BACKUP_ROOT" || fail "no se pudo preparar directorio de backups"
  [[ ! -e "$dir" ]] || fail "el backup ya existe: $backup_id"
  mkdir -m 0700 "$dir" || fail "no se pudo crear backup"
  mkdir -p "$dir/files"
  chmod 0700 "$dir/files"
  : > "$dir/manifest"
  while IFS= read -r p; do
    if [[ -e "$p" || -L "$p" ]]; then
      printf '%s\t1\n' "$p" >> "$dir/manifest"
      dest="$dir/files$p"
      mkdir -p "$(dirname "$dest")"
      cp -a "$p" "$dest" || fail "no se pudo respaldar $p"
    else
      printf '%s\t0\n' "$p" >> "$dir/manifest"
    fi
  done < <(backup_paths "$user")
  printf '%s\n' "$backup_id" > "$dir/backup_id"
  chmod 0600 "$dir/backup_id"
}

restore_backup_dir() {
  local dir="$1" p existed src
  [[ -n "$dir" && -d "$dir" ]] || fail "backup no encontrado"
  [[ -f "$dir/manifest" ]] || fail "backup incompleto"
  while IFS=$'\t' read -r p existed; do
    [[ "$p" == /* && "$p" != *".."* && "$p" != "/" ]] || fail "ruta de backup invalida"
    if [[ "$existed" == "1" ]]; then
      src="$dir/files$p"
      [[ -e "$src" || -L "$src" ]] || fail "elemento de backup ausente: $p"
      rm -rf -- "$p" 2>/dev/null || true
      mkdir -p "$(dirname "$p")"
      cp -a "$src" "$p" || fail "no se pudo restaurar $p"
    else
      rm -rf -- "$p" 2>/dev/null || true
    fi
  done < "$dir/manifest"
  restore_context /usr/local/lib/infraops /usr/local/sbin "$SUDOERS_DIR"
  if command -v visudo >/dev/null 2>&1; then
    visudo -c >/dev/null 2>&1 || echo "advertencia: sudoers invalido tras restaurar backup" >&2
  fi
}

install_helpers_bundle() {
  local final="$MANAGED_LIB_ROOT/$BUNDLE_HASH" tmp name target p linktmp sha actual
  install -d -m 0755 -o root -g root /usr/local/lib
  install -d -m 0755 -o root -g root /usr/local/lib/infraops
  install -d -m 0755 -o root -g root "$MANAGED_LIB_ROOT"
  if [[ -e "$final" ]]; then
    [[ -d "$final" && ! -L "$final" ]] || fail "ruta de version de helpers invalida"
    for name in "${HELPERS[@]}"; do
      [[ -f "$final/$name" ]] || fail "bundle versionado incompleto: $name"
      actual="$(sha256sum "$final/$name" 2>/dev/null | awk '{print $1}')"
      [[ "$actual" == "${HELPER_SHA[$name]}" ]] || fail "bundle versionado alterado: $name"
    done
  else
    tmp="$MANAGED_LIB_ROOT/.tmp-$BUNDLE_HASH-$$"
    BUNDLE_TMP="$tmp"
    rm -rf "$tmp"
    mkdir -p "$tmp"
    chmod 0755 "$tmp"
    chown root:root "$tmp"
    for name in "${HELPERS[@]}"; do
      [[ -n "${HELPER_B64[$name]:-}" ]] || fail "helper embebido ausente: $name"
      printf '%s' "${HELPER_B64[$name]}" | base64 -d > "$tmp/$name" || fail "no se pudo decodificar $name"
      actual="$(sha256sum "$tmp/$name" 2>/dev/null | awk '{print $1}')"
      [[ "$actual" == "${HELPER_SHA[$name]}" ]] || fail "hash de helper no coincide: $name"
      chown root:root "$tmp/$name"
      chmod 0755 "$tmp/$name"
    done
    restore_context "$tmp"
    mv "$tmp" "$final" || fail "no se pudo publicar version de helpers"
    BUNDLE_TMP=""
  fi
  for name in "${HELPERS[@]}"; do
    target="$final/$name"
    p="/usr/local/sbin/$name"
    if [[ -d "$p" && ! -L "$p" ]]; then fail "conflicto en $p"; fi
    linktmp="/usr/local/sbin/.infraops-tmp-$$-$name"
    rm -f "$linktmp"
    ln -s "$target" "$linktmp" || fail "no se pudo crear enlace para $name"
    chown -h root:root "$linktmp" 2>/dev/null || true
    if ! mv -Tf "$linktmp" "$p"; then
      rm -f "$linktmp"
      fail "no se pudo enlazar $name"
    fi
  done
  restore_context "$MANAGED_LIB_ROOT" /usr/local/sbin
}

write_sudoers() {
  local user="$1" target legacy tmp rules
  command -v visudo >/dev/null 2>&1 || fail "visudo no disponible"
  install -d -m 0755 -o root -g root "$SUDOERS_DIR"
  target="$(sudoers_file_for "$user")"
  legacy="$(legacy_sudoers_file "$user")"
  tmp="$SUDOERS_DIR/.infraops-tmp-${user}-$$"
  SUDOERS_TMP="$tmp"
  rm -f "$tmp"
  sudoers_content "$user" > "$tmp" || fail "no se pudo generar sudoers"
  chown root:root "$tmp"
  chmod 0440 "$tmp"
  visudo -cf "$tmp" >/dev/null 2>&1 || fail "sudoers generado invalido"
  mv -Tf "$tmp" "$target" || fail "no se pudo publicar sudoers"
  SUDOERS_TMP=""
  restore_context "$target"
  visudo -c >/dev/null 2>&1 || fail "validacion completa de sudoers fallo"
  if command -v sudo >/dev/null 2>&1; then
    rules="$(sudo -n -l -U "$user" 2>&1)" || fail "sudo -l fallo para el usuario"
    printf '%s' "$rules" | grep -Fq "/usr/local/sbin/infraops-bootstrap-helper" || fail "sudo -l no muestra reglas de InfraOps para el usuario"
  fi
  if [[ -e "$legacy" || -L "$legacy" ]]; then
    if [[ -f "$legacy" ]] && head -n1 "$legacy" 2>/dev/null | grep -q "^${LEGACY_HEADER_PREFIX} "; then
      rm -f "$legacy"
      visudo -c >/dev/null 2>&1 || fail "validacion completa de sudoers fallo tras retirar sudoers legado"
      restore_context "$SUDOERS_DIR"
    else
      fail "sudoers legado ajeno detectado"
    fi
  fi
}

write_state() {
  local user="$1" profile="$2" backup_id="$3" state marker tmp anchor_file anchor_hash sudoers_file sudoers_hash updated
  install -d -m 0755 -o root -g root /var/lib/infraops
  install -d -m 0755 -o root -g root "$STATE_DIR"
  sudoers_file="$(sudoers_file_for "$user")"
  sudoers_hash="$(sha256sum "$sudoers_file" 2>/dev/null | awk '{print $1}')"
  anchor_file="/usr/local/sbin/infraops-bootstrap-helper"
  anchor_hash="-"
  if [[ -f "$anchor_file" ]]; then anchor_hash="$(sha256sum "$anchor_file" 2>/dev/null | awk '{print $1}')"; fi
  updated="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  state="$(state_file_for "$user")"
  tmp="${state}.tmp.$$"
  {
    echo "bundle_hash=$BUNDLE_HASH"
    echo "applied_hash=$BUNDLE_HASH"
    echo "last_profile=$profile"
    echo "sudoers_file=$sudoers_file"
    echo "sudoers_hash=$sudoers_hash"
    echo "anchor_hash=$anchor_hash"
    echo "backup_id=$backup_id"
    echo "updated_at=$updated"
  } > "$tmp" || fail "no se pudo escribir estado"
  chown root:root "$tmp"
  chmod 0644 "$tmp"
  mv -Tf "$tmp" "$state" || fail "no se pudo publicar estado"
  marker="$(marker_file "$profile" "$user")"
  tmp="${marker}.tmp.$$"
  printf '%s\n' "$BUNDLE_HASH" > "$tmp" || fail "no se pudo escribir marcador"
  chown root:root "$tmp"
  chmod 0644 "$tmp"
  mv -Tf "$tmp" "$marker" || fail "no se pudo publicar marcador"
  restore_context "$STATE_DIR"
}

apply_profile() {
  local profile="$1" user="$2" conflicts joined backup_id
  require_root
  acquire_lock
  conflicts="$(conflicts_csv "$user")"
  if [[ -n "$conflicts" ]]; then
    joined="${conflicts//,/, }"
    fail "conflictos con archivos no gestionados por InfraOps: $joined"
  fi
  backup_id="bootstrap-${user}-$(date -u +%Y%m%dT%H%M%SZ)-$$"
  CURRENT_BACKUP="$BACKUP_ROOT/$backup_id"
  create_backup "$user" "$backup_id"
  APPLY_IN_PROGRESS=1
  if [[ "$profile" == "base" ]]; then
    install_packages
  fi
  install_helpers_bundle
  write_sudoers "$user"
  write_state "$user" "$profile" "$backup_id"
  APPLY_OK=1
  APPLY_IN_PROGRESS=0
  echo "applied|${profile}|${BUNDLE_HASH}|${backup_id}"
}

rollback_action() {
  local user="$1" previous="$2" state current dir
  require_root
  acquire_lock
  state="$(state_file_for "$user")"
  current="$(state_get "$state" backup_id)"
  if [[ -z "$current" || "$current" == "-" ]]; then
    echo "noop"
    return 0
  fi
  [[ "$current" =~ ^bootstrap-[A-Za-z0-9-]+$ ]] || fail "backup id invalido"
  if [[ "$previous" != "-" ]]; then
    [[ "$previous" =~ ^bootstrap-[A-Za-z0-9-]+$ ]] || fail "backup previo invalido"
    if [[ "$previous" == "$current" ]]; then
      echo "noop"
      return 0
    fi
  fi
  dir="$BACKUP_ROOT/$current"
  [[ -d "$dir" ]] || fail "backup no encontrado: $current"
  restore_backup_dir "$dir"
  echo "rolled_back|${current}"
}

action="${1:-}"
case "$action" in
  state)
    profile="${2:-}"; user="${3:-}"
    valid_profile "$profile" || fail "perfil no valido"
    require_user "$user"
    emit_state "$profile" "$user"
    ;;
  apply)
    profile="${2:-}"; user="${3:-}"
    valid_profile "$profile" || fail "perfil no valido"
    require_user "$user"
    apply_profile "$profile" "$user"
    ;;
  rollback)
    profile="${2:-}"; user="${3:-}"; previous="${4:--}"
    valid_profile "$profile" || fail "perfil no valido"
    require_user "$user"
    rollback_action "$user" "$previous"
    ;;
  *) fail "accion no valida" ;;
esac
