# QuantumShield

**A local messaging lab for hybrid TLS 1.3 and signed file transfers**

How can a recipient check that a downloaded file matches the one the sender selected? QuantumShield follows a file from the sender’s browser through two OpenSSL endpoints to the recipient’s browser. It checks the digest at both ends and blocks the download if the signed transfer details change.

**[Watch the 71-second demo](docs/QuantumShield-Demo.mp4)** · [Project report](docs/QuantumShield-Report.pdf) · [Test results](docs/test-results.txt) · [Setup and API guide](GUIDE.md)

[![QuantumShield demonstration of hybrid TLS, signed file delivery and comparison charts](docs/preview.gif)](docs/QuantumShield-Demo.mp4)

> **Trust boundary**  
> Flask controls both OpenSSL endpoints and can read the content. The hybrid TLS session runs between those two local processes. Browser HTTPS is separate. This project demonstrates post-quantum techniques in a controlled environment and does not provide end-to-end encryption between user devices. Use sample data only.

## Watch the demo

The [MP4](docs/QuantumShield-Demo.mp4) uses captures from a running instance, with captions and edited timing. If GitHub shows a file page, choose **View raw** or **Download raw file** to play it.

| Time | What to look for |
| --- | --- |
| 00:04 | Alice creates an account and connects to Bob in a separate browser session. |
| 00:11 | The channel panel shows TLS 1.3, X25519MLKEM768 and ML-DSA-65. |
| 00:16 | Alice sends a message and Bob replies. |
| 00:23 | Alice sends a sample. Bob checks the signed digest and downloads the file. |
| 00:43 | Bob reviews account activity without exposing message content in the log. |
| 00:48 | The benchmark compares two key exchanges and exports ten observations. |
| 01:00 | Ending the channel clears its in-memory messages and files for both users. |

## How delivery works

1. **Authenticate.** Flask stores scrypt password hashes in SQLite. Separate browser sessions identify the sender and recipient. Each room belongs to one pair of accounts.
2. **Establish the channel.** The server creates temporary peer certificates. Both local endpoints verify each other during TLS 1.3 setup. The messenger requires X25519MLKEM768, ML-DSA-65 and AES-256-GCM.
3. **Sign the manifest.** The sender’s browser computes SHA-256. The server checks the upload and signs its digest, filename, length, account names, roles, transfer ID and time using a temporary ML-DSA-65 key.
4. **Verify before saving.** The receiving endpoint checks the signature and digest. Only the recipient account can download. The application repeats verification, then the recipient’s browser hashes the bytes before saving.

Each channel holds up to 200 messages and 30 files, with a 5 MiB limit per file and 20 MiB in total. Content expires after 30 minutes without a send. Accounts and recent security events persist locally.

## Run locally

Use Ubuntu or WSL with Python 3.11+ and an OpenSSL CLI that supports the required group and signatures. The reference run used Python 3.12.16 and OpenSSL 3.5.10.

**Windows with Ubuntu WSL** — Extract the repository, double-click **Start QuantumShield.cmd** and follow [START-HERE.txt](START-HERE.txt). The launcher can prepare a local Python environment. Initial installation may need network access.

**Linux or WSL terminal** — From the folder containing launch.sh, run

```bash
bash launch.sh
```

Open [the local app](https://127.0.0.1:5443). The launcher generates a self-signed certificate. Compare its fingerprint with the one displayed in the terminal. Use a normal window for Alice and a private window for Bob. Register both accounts before connecting. Send [sample.txt](sample.txt), then choose **Verify & download** in Bob’s window.

## Validation

**19 automated checks passed** in the [recorded run](docs/test-results.txt). They cover mutual authentication, rejection of a classical-only connection in the messenger, session expiry, account isolation, transfer limits and tampering with contents, signatures and filenames. A separate [Chromium test](browser_check.py) compared downloads in both directions byte for byte and checked both CSV exports.

```bash
bash launch.sh test
bash launch.sh benchmark
```

### Example benchmark

The [report run](docs/results.json) used five trials per group, alternating order. Each trial kept ML-DSA-65 signatures and the cipher suite fixed. The benchmark uses separate connections so the messenger’s hybrid requirement stays in effect.

| Key exchange | Median setup | 128-byte message | 256 KiB signed file |
| --- | ---: | ---: | ---: |
| X25519MLKEM768 | 18.184 ms | 0.358 ms | 11.673 ms |
| X25519 | 18.786 ms | 0.306 ms | 11.792 ms |

Setup includes temporary certificates, process startup, readiness retries and handshake verification. Five local trials cannot establish an algorithm speed ranking. The [video’s CSV](docs/demo-benchmark.csv) comes from a separate run, so its values differ.

## Project map

| Area | Source |
| --- | --- |
| Authentication, sessions, API and activity log | [app.py](app.py) |
| Account pairs, channel lifetime and authorization | [service.py](service.py) |
| TLS policy and OpenSSL process management | [quantumshield.py](quantumshield.py) and [chat_engine.py](chat_engine.py) |
| Signed files and integrity checks | [transfers.py](transfers.py) |
| Comparison trials | [benchmark.py](benchmark.py) |
| Browser interface | [templates](templates/) and [static](static/) |

**Dileep Kumar Reddy Kolli** · MSc Cybersecurity & Data Science · ESAIP
