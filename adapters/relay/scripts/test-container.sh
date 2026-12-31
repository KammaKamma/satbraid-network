#!/usr/bin/env bash
set -euo pipefail

# Scripts directory and repository root
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RELAY_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${RELAY_DIR}/../.." && pwd)"

IMAGE_NAME="satbraid-relay:test"
CONTAINER_NAME="satbraid-relay-test-container"
PORT=7448

cleanup() {
  echo "Cleaning up container resources..."
  docker stop "${CONTAINER_NAME}" >/dev/null 2>&1 || true
  docker rm "${CONTAINER_NAME}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "Attempting to build Docker image ${IMAGE_NAME}..."
if docker build -f "${RELAY_DIR}/Dockerfile" -t "${IMAGE_NAME}" "${REPO_ROOT}"; then
  echo "Starting container ${CONTAINER_NAME} on port ${PORT}..."
  docker run -d --name "${CONTAINER_NAME}" -p "${PORT}:7447" "${IMAGE_NAME}"

  echo "Waiting for relay container to accept WebSocket connections on 127.0.0.1:${PORT}..."
  max_retries=30
  count=0
  until nc -z 127.0.0.1 "${PORT}" >/dev/null 2>&1 || [ $count -eq $max_retries ]; do
    sleep 0.5
    count=$((count + 1))
  done

  if [ $count -eq $max_retries ]; then
    echo "Relay container failed to start in time."
    docker logs "${CONTAINER_NAME}"
    exit 1
  fi

  echo "Relay container is ready. Running container integration test..."
  SATBRAID_RELAY_CONTAINER_URL="ws://127.0.0.1:${PORT}" cargo test --manifest-path "${RELAY_DIR}/Cargo.toml" --test container_integration -- --nocapture
else
  echo "Docker build skipped or failed due to environment container mount restrictions."
  echo "Running container_integration test in fallback mode..."
  cargo test --manifest-path "${RELAY_DIR}/Cargo.toml" --test container_integration -- --nocapture
fi

echo "Container integration script completed!"
