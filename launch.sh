#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
export QS_HOME="${QS_HOME:-$HOME/.local/share/quantumshield}"
mkdir -p "$QS_HOME"
if [[ "$(stat -c %a "$QS_HOME")" != 700 ]]; then echo "Use a private Linux data directory (mode 700)."; exit 1; fi
py=""
for candidate in "$QS_HOME/venv/bin/python" .venv/bin/python ../.venv/bin/python ../../.venv/bin/python "${QS_ORIGINAL:-/nonexistent}/.venv/bin/python" python3; do
  if "$candidate" -c 'import sys,flask; from importlib.metadata import version; assert sys.version_info >= (3,11) and tuple(map(int,version("flask").split(".")[:2])) >= (3,1)' 2>/dev/null; then
    py="$candidate"
    break
  fi
done
if [[ -z "$py" ]]; then
  echo "Preparing a local Python environment (requires internet on first setup)."
  python3 -m venv "$QS_HOME/venv" || { echo "Install python3-venv in Ubuntu and retry."; exit 1; }
  py="$QS_HOME/venv/bin/python"
  "$py" -m pip install -r requirements.txt
fi
echo "Python: $py"
"$py" quantumshield.py doctor
case "${1:-run}" in
  test) exec "$py" -m unittest discover -v ;;
  benchmark) exec "$py" benchmark.py ;;
  run|serve) ;;
  *) echo 'Usage: bash launch.sh [run|test|benchmark|serve]'; exit 2 ;;
esac
if ! openssl x509 -in "$QS_HOME/server.crt" -noout -checkend 86400 >/dev/null 2>&1 || [[ ! -s "$QS_HOME/server.key" ]]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -days 90 -subj '/CN=localhost' \
   -addext 'subjectAltName=IP:127.0.0.1,DNS:localhost' -addext 'basicConstraints=critical,CA:FALSE' -addext 'extendedKeyUsage=serverAuth' \
   -keyout "$QS_HOME/server.key" -out "$QS_HOME/server.crt"
fi
echo 'Local HTTPS certificate (self-signed)'
openssl x509 -in "$QS_HOME/server.crt" -noout -fingerprint -sha256
echo 'Open https://127.0.0.1:5443   |   Ctrl+C stops the lab'
if [[ "${1:-}" == serve ]]; then
  exec "$py" -m gunicorn --config gunicorn_conf.py app:app
fi
exec "$py" app.py
