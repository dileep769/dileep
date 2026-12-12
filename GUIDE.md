## Environment

Use Linux or Ubuntu on WSL with Python 3.11+, Flask 3.1, Werkzeug 3.1 and an OpenSSL CLI with X25519MLKEM768, ML-DSA-65 and TLS 1.3. The included checks ran on Linux with Python 3.12.16 and OpenSSL 3.5.10. Browser tests used Chromium. No Python packages for post-quantum primitives are needed. All frontend resources are local.

Windows launchers use the default WSL distribution. They pass the original project path through WSLENV. If Python cannot be found there, launch.sh checks other local environments or bootstraps a private environment from requirements.txt. If the OS lacks venv support, install the matching Python venv package in Ubuntu. A manual alternative from the extracted directory in WSL is

    python3 -m venv .venv
    .venv/bin/python -m pip install -r requirements.txt
    bash launch.sh

The HTTPS endpoint is https://127.0.0.1:5443. It does not depend on the earlier port 5000 or old certificate. No administrator privileges are required for normal launch. Do not run this project as root.

## Deployment and verification

The default is the threaded Flask development server for local demonstrations. An optional single-worker Gunicorn deployment uses the same loopback HTTPS certificate and data folder. In a clean copy with Python 3.11+ use

    python3 -m venv .venv
    .venv/bin/python -m pip install -r requirements.txt gunicorn==27.0.1
    QS_HOME="$HOME/.local/share/quantumshield-serve" bash launch.sh serve

Use one worker, without preload. The event loop and OpenSSL pipes live in the worker process. Stop any previous instance on 5443. Do not expose this service to the public internet. The Windows launcher was not executed on Windows in the build environment.

For a separate certificate check in the default deployment, in WSL use

    curl --cacert "$HOME/.local/share/quantumshield/server.crt" https://127.0.0.1:5443/

Use Run tests.cmd or bash launch.sh test. The tests use temporary databases and certificates. Run benchmark.cmd or bash launch.sh benchmark prints diagnostics followed by JSON. Running python benchmark.py directly emits only JSON. The dashboard also exports CSV.

Optional browser check requires Playwright. Stop the regular server, start an isolated instance in WSL with QS_HOME="$(mktemp -d)" bash launch.sh, then in another WSL terminal inside the extracted folder use

    python3 -m venv /tmp/qs-browser-env
    /tmp/qs-browser-env/bin/python -m pip install playwright
    /tmp/qs-browser-env/bin/python -m playwright install chromium
    /tmp/qs-browser-env/bin/python browser_check.py

This test creates temporary accounts on the running instance, accepts its local self-signed certificate for this browser context, sends sample.txt both ways and checks downloads and CSV output. Use a disposable instance only. It simulates desktop and phone-size windows. It does not test certificate trust. See docs/browser-results.txt, docs/test-results.txt and docs/results.json.

## Design and boundaries

* app.py handles HTTPS routes, account registration and login, authorization and audit events. SQLite stores scrypt password hashes, hashed session tokens, CSRF values, recent failure times and the last 300 events per user. Five failed logins in five minutes throttle that username. Sessions expire after 30 minutes without a POST or eight hours total. Polling does not renew them. There is no password recovery or identity vetting.
* service.py serializes channel operations on one asyncio thread. The two usernames determine the internal Alice and Bob slots in sorted order. The server assigns the sender from the session. Connect creates or joins a channel. It does not assert that the other account is online. Reconnect using the same peer name after a refresh. End & clear removes the room for both users. Logout revokes only the current session.
* quantumshield.py and chat_engine.py run paired OpenSSL processes on loopback with ephemeral per-channel certificates, mutual certificate verification, TLS 1.3, X25519MLKEM768, ML-DSA-65 and AES-256-GCM. The OpenSSL diagnostics describe the internal connection. Browser HTTPS uses a separate local EC certificate. No browser-to-browser end-to-end encryption or persistent user signing keys are claimed.
* transfers.py signs a manifest containing IDs, account names, roles, filename, length, time and SHA-256. The receiving endpoint checks the digest and ML-DSA signature before accepting bytes and before download. The upload browser hashes the selected file. The recipient browser checks the received blob against the server manifest before saving. Only the recipient account may retrieve the file through the app. A compromised server could read or replace data. Files are not scanned for malware.
* Eight rooms maximum. Each holds up to 200 text entries, 30 files and 20 MiB in total, 5 MiB per file. Rooms expire 30 minutes after creation or the last successful send. A cleanup timer runs every 15 seconds. Restart clears rooms. RAM cleanup is not guaranteed secure erasure. User accounts and security events persist in the private Linux folder ~/.local/share/quantumshield by default. Local terminal logs can include usernames. Keep the folder private. CLI init creates separate keys and is not required by the web app.
* benchmark.py runs independent loopback trials. The comparison group changes only key exchange. The ML-DSA signature remains constant. Five samples per group do not establish which algorithm is faster. Results include setup overhead. Live messenger channels always require the hybrid group.

## API guide

All routes use HTTPS on the same origin. POSTs require X-QuantumShield set to 1. Register or login at /api/auth/register or /api/auth/login with a JSON username and password. The response sets an HttpOnly Secure SameSite=Strict cookie. GET /api/me returns the current username and CSRF token. Send the token as X-CSRF on other requests. POST /api/logout revokes the cookie.

POST /api/room/<peer>/connect returns the room ID, handshake, history and file metadata. GET /api/room/<peer>/state polls the same structure. Use X-Room with the current room ID for the remaining POST actions. Message takes JSON with text. Upload takes application/octet-stream with X-File-Name (percent-encoded) and X-SHA256 (lowercase hex). Download takes JSON with id. Close clears both sides. Action names are lowercase. GET /api/audit returns user events. POST /api/benchmark runs the comparison.

## Presentation

Start with the included sample file. Show both sessions, then show that only the recipient has a download button. Inspect the digest and run the benchmark. Explain which layer is hybrid and why trusting the local server is a limitation. The report in docs summarizes the measured experiment.
