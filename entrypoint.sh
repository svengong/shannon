#!/bin/bash
set -euo pipefail

TARGET_UID="${SHANNON_HOST_UID:-}"
TARGET_GID="${SHANNON_HOST_GID:-}"
CURRENT_UID=$(id -u pentest 2>/dev/null || echo "")
CURRENT_GID=$(id -g pentest 2>/dev/null || echo "")

if [ "$(id -u)" -eq 0 ] && [ -n "$TARGET_UID" ] && [ -n "$TARGET_GID" ] && [ "$TARGET_UID" != "0" ] && { [ "$TARGET_UID" != "$CURRENT_UID" ] || [ "$TARGET_GID" != "$CURRENT_GID" ]; }; then
  userdel pentest 2>/dev/null || true
  groupdel pentest 2>/dev/null || true

  EXISTING_GROUP=$(getent group "$TARGET_GID" | cut -d: -f1 || true)
  if [ -n "$EXISTING_GROUP" ]; then
    useradd -u "$TARGET_UID" -g "$EXISTING_GROUP" -s /bin/bash -M pentest
  else
    groupadd -g "$TARGET_GID" pentest
    useradd -u "$TARGET_UID" -g pentest -s /bin/bash -M pentest
  fi

  chown "$TARGET_UID:$TARGET_GID" /app/workspaces 2>/dev/null || true
  chown -R "$TARGET_UID:$TARGET_GID" /app/sessions /tmp/.pi 2>/dev/null || true
fi

if [ "$(id -u)" -eq 0 ] && [ "${TARGET_UID:-}" != "0" ]; then
  exec /usr/local/bin/shannon-init --user pentest -- "$@"
fi
exec /usr/local/bin/shannon-init -- "$@"
