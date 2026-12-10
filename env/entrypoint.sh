#!/bin/sh
# Register the calling uid/gid (passed with `docker run --user`) so getpwuid() works.
uid=$(id -u); gid=$(id -g)
if ! getent passwd "$uid" >/dev/null 2>&1; then
    echo "${BUILD_USER:-builder}:x:${uid}:${gid}::${HOME:-/tmp}:/bin/bash" >> /etc/passwd
fi
if ! getent group "$gid" >/dev/null 2>&1; then
    echo "${BUILD_USER:-builder}:x:${gid}:" >> /etc/group
fi
# Java resolves user.home through getpwuid(); pin it to $HOME for sbt/coursier caches.
export JAVA_TOOL_OPTIONS="-Duser.home=${HOME} ${JAVA_TOOL_OPTIONS:-}"
# Project Python environment (created by env/setup-deps.sh) when present.
if [ -n "${PROJECT_ROOT}" ] && [ -f "${PROJECT_ROOT}/.venv/bin/activate" ]; then
    . "${PROJECT_ROOT}/.venv/bin/activate"
fi
exec "$@"
