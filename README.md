# AVPx Dedicated Server

A small server for playing **AVPx** (the Aliens versus Predator port) over the internet: a **list** of games, and a **relay** that carries each game's packets between its players. With it, a player whose internet provider shares one public address between many homes (carrier-grade NAT), whom nobody can reach from outside, can still host.

**It isn't running anywhere public yet.** SERVER-BLOCKERS.md says what must be done first, and no deploy runs while it lists anything.

## How it works

- **PROTOCOL.md** is the whole of what the server says and hears: every message, field and size, the list's HTTPS calls, a game's life from start to end, and the abuse limits. **CRYPTO.md** is the next version, sealed end to end and post-quantum, being built.
- **The list (HTTPS):** a host puts its game on it, and players read it.
- **The relay (UDP):** the host and each joiner talk only to the relay, which passes the game's packets between them, unread and unchanged. Each joiner gets a relay port of its own.
- **What our servers can see (version 2, CRYPTO.md).** Everything two games send each other is sealed end to end between the players' own games (handshake B), maps included when they stream, so **our servers can't read the maps, or any game traffic**: they see addresses, ports, sizes and timing.
- **Who may play (version 2).** A relay is open to anyone (the default, `"access": "open"`: each player's game sends its own key by itself, and the relay takes any key its ban list, `deploy/banned.txt`, doesn't name). A server only for friends is open with a password (`"password"` in its settings, made on the machine by `java/tools/MakeRelayPassword.java`: deploy/README.md, section 7). It's at least 12 characters, because it's the only wall such a server has. Each player proves their own key in handshake A, so a key can be banned. (`"access": "approved"`, a relay that takes only the players its owner approved by their access code, is legacy: games since 2026-12-02 show no code.)
- **The server is Java** (`java/`), with Java SE only: no library, and no build tool that fetches packages.
  - `java/src/avpx/relay/` holds the relay: messages, passes, limits, the core and the UDP sockets.
  - `java/src/avpx/list/` holds the list: the strict JSON reader, requests, listings and the HTTPS server.
  - `java/src/avpx/` holds the settings, the log and the start.
  - The tests are in `java/test/`, and the tools (the coding standard, the take-outs, the smoke test, get-jdk.sh) in `java/tools/`.

## Quick start: run it on your own Linux machine

Everything here stays on your machine: the server listens on 127.0.0.1 only, and the certificate is a throwaway one for `localhost`.

1. **The JDK.** The server is built and run with one JDK only, the x64 Linux one, which this fetches and checks (its signature by Adoptium's key, its sha256 and its version) before anything runs it. It needs `curl`, `gpg`, `sha256sum` and `tar`, no root, and nothing from your home folder.
   ```
   sh java/tools/get-jdk.sh "$HOME/avpx-jdk"
   export JAVA_HOME="$HOME/avpx-jdk"
   ```
   It only fills a folder that isn't there yet, so to fetch it again, `rm -rf "$HOME/avpx-jdk"` first. On another kind of machine (ARM, say), it stops at the version check, without running anything.
2. **Build it, and run every test.** It's plain javac and jar, with every warning an error:
   ```
   sh java/build.sh
   ```
   Add `AVPX_LIVE=1` in front to include the tests that open real sockets, on 127.0.0.1 only (UDP 37500 to 37502, and a free TCP port for the list: none of the ports in step 4). It makes `java/build/avpx-server.jar` and `java/build/avpx-smoke.jar`, the same bytes every time for the same code.
3. **A throwaway certificate,** in a folder of its own, never committed:
   ```
   mkdir -p "$HOME/avpx-try" && cd "$HOME/avpx-try"
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout list-test-key.pem -out list-test.pem -days 1 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=serverAuth"
   ```
4. **The settings.** The server reads `/etc/avpx/settings.json`, and nothing given on its command line, so nothing can point it at another file. So this step needs root. Make a pass key with `openssl rand -hex 32`, and write the file with that key, and your folder in place of `/home/you/avpx-try`:
   ```
   {
     "region": "virginia",
     "passKey": "PASS_KEY",
     "relayAddress": "127.0.0.1",
     "controlPort": 27500,
     "relayPorts": "27501-27564",
     "logFile": "/home/you/avpx-try/server.log",
     "list": {
       "address": "127.0.0.1",
       "port": 8443,
       "certFile": "/home/you/avpx-try/list-test.pem",
       "keyFile": "/home/you/avpx-try/list-test-key.pem",
       "relays": [{ "region": "virginia", "host": "localhost", "port": 27500 }]
     }
   }
   ```
   Write it as `settings.json` in your folder, then put it where the server reads it, readable by you, who'll run the server:
   ```
   sudo mkdir -p /etc/avpx && sudo install -m 0644 settings.json /etc/avpx/settings.json
   ```
   A pass key anyone on the machine can read is fine here only because this one is a throwaway, for a try on your own machine. On a real server, the file is readable by root and the server's own user only (deploy/README.md). `deploy/settings.example.json` has every setting.
   The key file must be PKCS#8 (its first line `-----BEGIN PRIVATE KEY-----`), which OpenSSL 3 writes. An older openssl may write `EC PRIVATE KEY` instead: `openssl pkcs8 -topk8 -nocrypt -in list-test-key.pem -out key8.pem`, then use `key8.pem`.
5. **Run it:** `"$JAVA_HOME/bin/java" -jar java/build/avpx-server.jar`. It says which ports it listens on (never an address: its log holds none). Ctrl+C stops it cleanly: it writes its last counts, and closes its log.
6. **Check it works,** from another terminal, in the certificate's folder (the smoke test finds `list-test.pem` and `server.log` there):
   ```
   cd "$HOME/avpx-try" && "$JAVA_HOME/bin/java" -jar /path/to/repo/java/build/avpx-smoke.jar
   ```
   It plays a whole game through the server from outside it: the list, a room, a joiner, 100 packets each way, hostile packets refused, and the log holding no address. Then it prints its 38 checks, each `PASS` or `FAIL`, and exits 0 only if all pass. The settings above are exactly the ones it expects. It trusts only `list-test.pem`, for the name `localhost`. `--without-log` leaves out its six checks of the log.

## The rules this is built to

- **Security first (AVP Tao 1).** Nothing third-party, and nothing precompiled. Every change passes every gate (GATES.md): the tests, the coding standard, the take-outs, the smoke test, CodeQL and Snyk.
- **Everything that arrives is hostile (Tao 3).** Every field has a written limit, and anything else is refused.
- **No IP addresses are written anywhere.** The logs are counts and times.
- **Built to be picked up decades from now (Tao 2).** The comments are in plain words (CODING-STANDARD.md), and every limit has a test that would notice it going.

## Putting it on a machine

`deploy/README.md`: a test machine by hand, step by step, and the public machine, which fetches each deploy the owner approves on GitHub itself (deploy/pull-deploy.sh), with no key or token stored anywhere.

## The game's side

The game's half (its "Find games" page, the list call, and the relay mode in its networking code) lives in the game's own repository, github.com/Melanikus/AvP.

## Writing it in another language

PORTING.md: the spec in the order to read it, the tests to port first, and the traps.

## Reporting a security problem

Use GitHub's private vulnerability reporting on this repository (Security, "Report a vulnerability"), never a public issue.

## Licence *(to come: the owner's choice)*
