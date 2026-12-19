#!/bin/sh
set -eu
cd /data
export SUPERLINK_UPDATES=/updates
if [ -f /updates/starting ]; then
  if [ -f /updates/current ]; then mv /updates/current /updates/failed; fi
  if [ -x /updates/previous ]; then mv /updates/previous /updates/current; fi
  rm /updates/starting
fi
if [ -x /updates/pending ]; then
  if [ -x /updates/current ]; then cp /updates/current /updates/previous; fi
  touch /updates/starting
  mv /updates/pending /updates/current
fi
if [ -x /updates/current ]; then exec /updates/current "$@"; fi
exec /app/superlink "$@"
