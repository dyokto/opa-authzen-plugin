#!/usr/bin/env bash
# Runs the OIDF conformance suite's AuthZEN plans against a plugin image.
# Usage: PDP_IMAGE=... SUITE_VERSION=... run.sh
set -euo pipefail
cd "$(dirname "$0")"

export SUITE_PORT=${SUITE_PORT:-8443}
trap 'docker compose down --volumes >/dev/null 2>&1 || true; rm -rf .work' EXIT

rm -rf .work && mkdir .work
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=authzen test CA" \
  -keyout .work/ca.key -out .work/ca.crt 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=pdp" \
  -keyout .work/pdp.key -out .work/pdp.csr 2>/dev/null
printf 'subjectAltName=DNS:pdp,DNS:pdp-apikey\nextendedKeyUsage=serverAuth\n' >.work/san.ext
openssl x509 -req -in .work/pdp.csr -CA .work/ca.crt -CAkey .work/ca.key -CAcreateserial \
  -days 2 -extfile .work/san.ext -out .work/pdp.crt 2>/dev/null
chmod 644 .work/pdp.key # throwaway; the image does not run as the host user

docker compose up --detach --build --quiet-pull
python3 run.py "https://localhost:$SUITE_PORT" || {
  docker compose logs --tail 20 pdp pdp-apikey
  exit 1
}
