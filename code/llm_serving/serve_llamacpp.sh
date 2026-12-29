#!/usr/bin/env bash
# Serve the extractor / verifier model over an OpenAI-compatible endpoint.
set -euo pipefail
MODEL="${MODEL:?Set MODEL to a llama.cpp-compatible model repository and quantization}"
PORT="${PORT:-8080}"
CTX="${CTX:-98304}"
SLOTS="${SLOTS:-2}"
exec llama-server -hf "$MODEL" --alias local-model --host 127.0.0.1 --port "$PORT" \
     -c "$CTX" -np "$SLOTS" -ngl 99 --jinja -fa on
