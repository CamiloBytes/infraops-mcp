#!/bin/sh
set -eu

runtime=/run/infraops-runtime
export SESSION_SECRET="$(cat "$runtime/session-secret")"

case "${1:-}" in
  "")
    export LOCAL_TEST_PASSWORD="$(cat "$runtime/local-test-password")"
    exec pnpm --filter @infraops/backend db:seed -- --create-only
    ;;
  --rotate)
    umask 077
    next_password="$(mktemp "$runtime/.password.XXXXXX")"
    trap 'rm -f "$next_password"' EXIT
    openssl rand -base64 24 > "$next_password"
    export LOCAL_TEST_PASSWORD="$(cat "$next_password")"
    pnpm --filter @infraops/backend db:seed
    mv -f "$next_password" "$runtime/local-test-password"
    ;;
  *) printf '%s\n' "Argumento de seed no reconocido." >&2; exit 2 ;;
esac
