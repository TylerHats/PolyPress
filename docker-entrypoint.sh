#!/bin/sh
set -e

if [ "$(id -u)" = "0" ]; then
    # Ensure persistent directories exist and are owned by polypress (UID 1000)
    # for seamless upgrades from pre-v1.11.0 root-owned volumes/bind mounts.
    for dir in /app/data /app/backups /app/certs /app/branding; do
        mkdir -p "$dir"
        chown -R polypress:polypress "$dir" 2>/dev/null || true
    done

    # Enforce strict 0600 permissions on auto-generated secret/key files if present
    for secret in /app/data/.polypress_secret /app/data/.polypress_master.key /app/backend/.polypress_secret /app/backend/.polypress_master.key; do
        if [ -f "$secret" ]; then
            chown polypress:polypress "$secret" 2>/dev/null || true
            chmod 600 "$secret" 2>/dev/null || true
        fi
    done

    exec su-exec polypress:polypress "$@"
fi

exec "$@"
