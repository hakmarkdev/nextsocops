#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
model="${1:?Usage: run_local_proof.sh /path/to/model.gguf [port]}"
port="${2:-18081}"
python="${PYTHON:-python3}"
[[ -r "$model" ]] || { echo "Cannot read GGUF: $model" >&2; exit 1; }
"$python" -c 'import openai'
if curl --silent --max-time 1 --output /dev/null "http://127.0.0.1:$port/health"; then
  echo "Port $port is already serving HTTP. Choose a free port." >&2
  exit 1
fi
log="$(mktemp)"
llama-server -m "$model" --jinja -c 4096 -np 1 --host 127.0.0.1 --port "$port" \
  --chat-template-kwargs '{"enable_thinking": false}' >"$log" 2>&1 &
pid=$!
cleanup() {
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  rm -f "$log"
}
trap cleanup EXIT
for ((attempt=0; attempt<120; attempt++)); do
  if ! kill -0 "$pid" 2>/dev/null; then cat "$log" >&2; exit 1; fi
  if curl -fs "http://127.0.0.1:$port/health" >/dev/null; then break; fi
  sleep 1
done
curl -fs "http://127.0.0.1:$port/health" >/dev/null || { cat "$log" >&2; exit 1; }
"$python" "$root/eval/offline_demo.py" --port "$port"
"$python" "$root/eval/offline_demo.py" --port "$port" --test-file "$root/test.jsonl"
