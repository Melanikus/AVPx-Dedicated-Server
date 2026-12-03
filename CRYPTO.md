# How AVPx keeps games secret, sealed and fair (protocol version 2, a design)

Written 2026-11-08 by Melanikus. **This is the design the code is built from.** Parts of it are built: the Java server's whole version 2 relay (handshake A, the sealed control channel, handshake B passed through, sealed game datagrams passed through), and on the game's side handshakes A and B, the sealed channel and sealed game datagrams, with handshake A not yet wired into the game's networking. Section 12's signed files aren't built yet (section 12.1 says what stands in for the relays directory meanwhile). The game (Fifth, Primary), the Java server (Primary) and the list page (Fourth) build from it, and a fresh reviewer reads it. PROTOCOL.md describes version 1's messages, which the first test runs use. From network version 115 on, it also carries version 2's list fields (each game's fingerprint in `GET /v1/games`, each relay's static keys in `GET /v1/relay-keys`), kept apart by the game's network version. A relay speaks one version only: relays never mix the two, and there's no negotiation.

**How to read the marks:** **[CHECK]** means a fact from memory, not yet checked against the document named beside it. Every [CHECK] is confirmed, and the mark taken out, before any code is written on it. **[DECIDE]** marks a choice that belongs to the user (section 19).

## What this hides, what it doesn't, and what it's not for

Said once, plainly, for anyone who wonders whether version 2 is a safe way to send something that matters (the owner asked, 2026-11-09). **It isn't, and it isn't meant to be.**

**What it hides, from anyone on the path and from our own relay:**
- what's said: the control messages, the game itself, and chat lines;
- any change to them on the way;
- passing for the relay, or for an approved player, to the other side;
- from the relay itself: handshake B and the sealed game, which it passes on and can't read.

**What it doesn't hide:**
- **That it's AVPx.** Every datagram starts with a plain 4-byte marker (`AVPR`, `AVPE` or `AVPG`, sections 5, 7 and 9). The ports are fixed. The handshakes have fixed sizes and counts, the game sends at its own tick rate, and its packets aren't padded (section 9), so the sizes show roughly what's going on.
- **When, and how much.** Anyone on the path sees when a player plays, for how long, and how much goes each way.
- **Who plays with whom, from the relay.** It sees both players' addresses while a game runs (section 1). And anyone who can watch the relay's provider can match the two sides of a game by their timing.
- **Who each approved player is, from the list.** It keeps the name each player gave beside their fingerprint (section 6).

**The two ends:** anything on either player's PC (another program running as that user, or malware) reads it all in the clear. Sealing protects only what's between the two PCs.

**How sure it is:** it's young, first written 2026-11-08. It has had reads by this project's own sessions, a fresh one included, but no outside cryptographer has audited it. And its formal proofs don't pass yet (section 14).

**What it's not for:** anonymity; hiding that you play, or with whom; or protecting sensitive information of any kind. It's a game's protocol, recognisable on purpose. Making it hard to detect isn't a goal, and nothing here should be read as if it were.

## 1. What this protects, and what nothing can

**Who we defend against:**
- anyone on the path: the ISP, the Wi-Fi, the carrier-grade NAT;
- a fake relay or list, through a hijacked DNS name or certificate;
- **our own relay**, which must not be able to read or change a game between players. So the game traffic is sealed end to end, from host to joiner, and the relay only ever forwards ciphertext;
- players who change their game's files.

**What this gives:**
- secrecy and integrity of every message, between game and relay and from host to joiner;
- the host is the host the joiner meant, and the joiner the one who did the handshake;
- forward secrecy;
- no downgrade, and no replay;
- no amplification;
- a fair shared coin;
- proof that both sides hold the same files;
- signed releases and a signed relays directory.

**What nothing here can do:**
- **Stop a determined cheater.** A player owns their machine. They can keep an unchanged copy of the files to answer the file proof from (section 11) while playing with changed ones, or change the game in memory. The checks stop wrong versions, damaged files and casual edits. Only a game where the server decides everything can stop a determined cheater, and AvP's host-led netcode isn't that.
- **Hide who plays with whom from the relay.** The relay sees addresses and sizes, the way any relay does. It writes no address down (PROTOCOL.md), but it sees them while a game runs.
- **Make a two-player coin flip perfectly fair.** One side can always quit after seeing the result (section 11.2, with the rule that handles it).

## 2. One suite, no choices

Every key, signature and seal uses one fixed suite: **NSA's CNSA 2.0, as a hybrid of the classical and post-quantum parts.** There's no field that names a suite, and nothing to negotiate. A message from another version is refused (section 16).

| Job | Classical | Post-quantum | Both? |
|---|---|---|---|
| Key exchange | ECDH on P-384 | ML-KEM-1024 (FIPS 203) | both secrets go into the key schedule; a session holds unless both are broken |
| Signatures | ECDSA P-384 with SHA-384 | ML-DSA-87 (FIPS 204) | both are made, and both must check |
| Sealing | AES-256-GCM | (the same: 256-bit keys hold against quantum search) | |
| Hash, MAC, key derivation | SHA-384, HMAC-SHA-384, HKDF-SHA-384 | (the same) | |

**Sizes, in bytes, as they go on the wire:**

| Thing | Size |
|---|---|
| P-384 public key, uncompressed (0x04, X, Y) | 97 |
| ECDSA P-384 signature, r then s, 48 each | 96 |
| ML-KEM-1024 encapsulation key | 1,568 |
| ML-KEM-1024 ciphertext | 1,568 |
| ML-KEM-1024 shared secret | 32 |
| ML-DSA-87 public key | 2,592 |
| ML-DSA-87 signature | 4,627 |
| AES-256-GCM tag | 16 |
| SHA-384 output | 48 |

**Why not X25519, Ed25519 and ChaCha20-Poly1305?** They're as good, and smaller. But Windows' own crypto, CNG, has no Ed25519, so the game would need a library built from source for the signatures. P-384, ECDSA and AES-GCM are in all three platforms already. The post-quantum half (section 3) is the only part that may need a library.

## 3. Where each part comes from

No third-party crypto on the servers (AVP Tao 1). Each platform's own:

| Platform | P-384, ECDSA, AES-GCM, SHA-384, HKDF | ML-KEM-1024, ML-DSA-87 |
|---|---|---|
| Java 25 (LTS) | `KeyAgreement "ECDH"`, `Signature "SHA384withECDSA"`, `Cipher "AES/GCM/NoPadding"`; HKDF over HMAC-SHA384 (`javax.crypto.Mac`, in java.base), written out in the server's Hkdf.java so one short piece of code does both the whole of HKDF and the Expand alone. **Confirmed 2026-11-09 by Primary, in code:** `"HKDF-SHA384"` is one of JDK 25's KDF names (JEP 510, final in JDK 25), and HkdfTest holds Hkdf.java to it byte for byte, and to RFC 5869's own vectors | ML-KEM, JEP 496, and ML-DSA, JEP 497, both in JDK 24, through `javax.crypto.KEM` (JEP 452) and `Signature` |
| The game, Windows CNG (bcrypt.dll) | `BCRYPT_ECDH_P384_ALGORITHM`, `BCRYPT_ECDSA_P384_ALGORITHM`, `BCRYPT_AES_ALGORITHM` with `BCRYPT_CHAIN_MODE_GCM`, `BCRYPT_SHA384_ALGORITHM` with the HMAC flag. These have been in Windows since Windows 7 | ML-KEM and ML-DSA have been **generally available since the November 2025 update, on Windows 11 24H2 and 25H2** (at least the 2025-10 update KB5067036, per Microsoft's AD CS document), **and Windows Server 2025. Not on Windows 10.** Handles: `BCRYPT_MLKEM_ALG_HANDLE` (0x481) and `BCRYPT_MLDSA_ALG_HANDLE` (0x471), with the parameter set chosen through `BCryptSetProperty(BCRYPT_PARAMETER_SET_NAME, BCRYPT_MLKEM_PARAMETER_SET_1024 ...)`. Sources: Microsoft's Tech Community post "Post-Quantum Cryptography APIs Now Generally Available on Microsoft Platforms", and the AD CS document for the update number. Microsoft's sample page still says "prerelease"; that's out of date |

The platform facts in this table were read in the official documents by PO on 2026-11-08. The two marks left are each to be confirmed once, in code, before the code relies on them.

**What JDK 25 does, measured** (by Primary on the pinned Temurin 25.0.5+8, 2026-11-09). Each point is checked in the Java server's code, with a test and a take-out row:
1. **Key generation matches NIST's vectors exactly:**
   - ML-KEM-1024's key generation takes d and z as one 64-byte draw from the SecureRandom it's given, and gives NIST's encapsulation key exactly;
   - ML-DSA-87's takes the 32-byte seed, and gives NIST's public key exactly.
2. **Private keys:** PKCS#8's expandedKey form imports NIST's raw decapsulation key (3,168 bytes) and signing key (4,896 bytes). The JDK's own getEncoded writes the 64-byte seed form instead.
3. **Where JDK 25 checks too late** (it takes the key, and throws only when it's used), so our code checks first, before the JDK sees anything:
   - an ML-KEM encapsulation key with a coefficient of q or more (FIPS 203 section 7.2);
   - a long-form decapsulation key whose stored hash isn't H(ek) (FIPS 203 section 7.3);
   - a P-384 point that isn't on the curve: our code checks y^2 = x^3 + ax + b mod p before the key factory gets it.
4. **No ML-DSA context:** it signs and verifies with the empty context only (section 5.1, point 16).

**What the game does where Windows lacks ML-KEM or ML-DSA (decided below).** Neither choice falls back to classical-only. A fallback is an attack path, so there isn't one.
- **(a) CNG only.** Online play needs a Windows that has them. Others get a plain refusal: "Online play needs Windows 11 24H2 or later, with the October 2025 update or newer." This adds no code, but players on Windows 10, or on Windows 11 before 24H2, can't play online.
- **(b) The post-quantum half built from source into the game,** from the PQ Code Package's `mlkem-native` and `mldsa-native` (C; Apache-2.0, ISC or MIT; parts machine-proved). It's scanned and take-out tested like ENet; CNG still does the classical half and AES-GCM. One code path on every Windows, and no dependence on the OS version for decades (AVP Tao 2). It adds about 10,000 to 20,000 lines of C to review.
- **I recommend (b)**: it keeps every player and one code path, and the extra code is reviewable C under a permissive licence. Both are secure, but their risks differ, so the choice was the user's.

**Decided 2026-11-08 by the user: (b). Windows 10 plays, with the post-quantum half built from source.**

### 3.1 The post-quantum library: what comes in, and how

- **Upstream:** the PQ Code Package (PQCA, a Linux Foundation project), github.com/pq-code-package:
  - `mlkem-native`, for ML-KEM-1024;
  - `mldsa-native`, for ML-DSA-87.
- **Licence:**
  - Both LICENSE files say the library code is **Apache-2.0 OR ISC OR MIT**, at our choice. GitHub shows "NOASSERTION" because of the triple licence. The code began as forks of the public-domain reference code (pq-crystals' Kyber and Dilithium).
  - **Files outside the library itself may carry other terms:** "every file states its own SPDX-License-Identifier". So the reviewer checks the SPDX line of each file we take, and the game's licence notices name the one we choose, beside ENet's.
- **The exact versions,** from upstream's own release pages (looked up by PO on 2026-11-08; both are the newest release, and both are over two weeks old):

| | mlkem-native | mldsa-native |
|---|---|---|
| Release | **v2.0.0**, 2026-08-07 (earlier: 1.3.0, 1.2.0, 1.1.0, and 1.0.0 of 2025-06-04) | **v2.0.0**, 2026-08-07, **a stable release** (earlier: 1.0.0-alpha, -beta and -beta2) |
| Commit | `d1b2fe782888bdb761a50336012923180be7f502` | `834a90d5e846ffa1e1611bd24e160bb2e9b86d35` |
| Tag archive | github.com/pq-code-package/mlkem-native/archive/refs/tags/v2.0.0.tar.gz | github.com/pq-code-package/mldsa-native/archive/refs/tags/v2.0.0.tar.gz |
| Its SHA-256 | `76bf71771f09a25f30463218974ae10752d72bca34bbc470c7f6f8655f51d622` | `97a7305c32b62cbcae97891823176e18ca96d9eaafc3728587d75bb113862a40` |
| Its size | 1,256,351 bytes | 1,915,377 bytes |

  **The commit is the anchor.** GitHub makes tag archives on the fly, and has changed how it makes them before. If an archive's SHA-256 ever stops matching, the build stops: it never goes on with a new hash. A person then fetches the pinned commit and compares its tree with the reviewed one before anything else.
- **How it comes in:** as source only, never a built library (AVP Tao 1), the same way ENet does:
  - **a vcpkg overlay port, or the source kept in the repository;** the game's maintainers choose, as they did for ENet;
  - **pinned** by the commit hash and the archive's SHA-256;
  - **read first:** a person reads the whole of it before it's built or run, and records that in the AvP docs. Nothing in it runs before that;
  - **built** with the game's own flags;
  - **checked like our own code:** CodeQL C/C++, Snyk Code, the sanitizer run (AddressSanitizer and UndefinedBehaviorSanitizer), and take-out rows on the parts we call. Upstream's own test vectors, and the NIST ACVP vectors for ML-KEM-1024 and ML-DSA-87, run in the game's tests.
  - **Only the C is built,** with no assembly. The assembly paths are where upstream has some of its proofs, but the plain C is the same on every machine, and the game's x86 build is 32-bit.
- **What upstream has proved by machine, and what it hasn't** (each project's README at v2.0.0, read by PO on 2026-11-08):
  - **mlkem-native:**
    - **all of its C** (mlkem/src and mlkem/src/fips202) is proved memory-safe and type-safe, with no integer overflow, by CBMC;
    - its AArch64 and x86_64 assembly is proved functionally correct, memory-safe and constant-time, in HOL Light;
    - its SOUNDNESS.md sets out the limits of these proofs. The reviewer reads it.
  - **mldsa-native:**
    - CBMC proves there are no out-of-bounds accesses or integer overflows **in all the C its C backend uses**;
    - its assembly is proved in HOL Light, and Isabelle covers some parts;
    - timing leaks are checked with valgrind, not proved, and some samplers' constant time has no proof yet.
  - **What that means for the game, which builds the C only (32-bit x86):**
    - it gets the CBMC memory and overflow proofs for both;
    - **it doesn't get the functional-correctness or constant-time proofs,** which are for the assembly.
  - **So whether our build computes ML-KEM and ML-DSA right rests on tests:** upstream's own, NIST's ACVP vectors, and ours.
  - Its timing rests on upstream's valgrind checks, and on the reviewer's reading of the code that handles secrets. The game's own checks (the sanitizers, CodeQL, the take-outs) stand on their own, with no "already proved" credit.

### 3.1.1 What the game takes from each library, and nothing more

This comes from Fourth's list (AvP-docs, engine/pq-native-needs.md). The names of upstream's functions and build switches are confirmed by the reviewer at the pinned commits; until then they're described, not named.

| From | The game uses | And requires |
|---|---|---|
| mlkem-native | ML-KEM-1024 only, chosen when it's built: keypair, encapsulate, decapsulate | **encapsulate refuses a bad encapsulation key** (FIPS 203 section 7.2, the modulus check), and the game refuses the handshake on that error; decapsulate checks the decapsulation key's hash (section 7.3), and implicit rejection gives a pseudo-random secret, never an error the network can see |
| mlkem-native | the fixed-coins ("derand") keypair and encapsulate | **for test vectors only**, never in play |
| mlkem-native | a random-bytes hook the game supplies: `BCryptGenRandom(NULL, ..., BCRYPT_USE_SYSTEM_PREFERRED_RNG)` | **a failure stops the handshake.** If the hook can't report one, the game ends the session itself |
| mldsa-native | ML-DSA-87 **verify only**: the game signs nothing (section 4) | a malformed signature is refused, never read past; a verify-only build if v2.0.0 has a switch for it, or else the linker drops the rest (`/OPT:REF`). All of it is still read and scanned |
| both | their own FIPS 202 (SHAKE, SHA-3), built in | **a namespace prefix on every exported symbol of each,** since two Keccaks are linked into one program |
| both | plain C, one compilation unit if upstream offers one, no assembly | **built as C with the game's flags, /J included** (char unsigned). The reviewer checks neither relies on a signed char. Warnings are fixed in our own patches, never switched off, as with ENet |
| both | stack use within Windows' default 1 MB a thread | the reviewer notes each one's worst case; ML-DSA-87 verification runs on the list's thread |

### 3.2 One code path: the game never uses CNG for ML-KEM or ML-DSA, even where Windows has them

- **Two paths mean twice the bugs.** Each path would need its own tests, its own reading, and its own failure modes in the field. A fault in the path most players don't use would hide the longest.
- **Two paths make a choice, and a choice can be steered.** Whatever picks the path ("does this Windows have ML-KEM?") is something an attacker on the machine, or a broken Windows update, can change. One path has nothing to choose.
- **One path behaves the same for every player,** so a bug report from one is a bug report for all, and the test vectors prove every player's build at once.
- **The cost:** on Windows 11 24H2 and later, the OS's own ML-KEM goes unused. That gives up nothing in security: both implement the same standard, and both are checked against the same vectors.
- **CNG still does the classical half** (P-384, ECDSA, AES-GCM, SHA-384, HKDF over HMAC) on every Windows, because it has done that on every Windows since Windows 7. That's one path too.

## 4. The keys: who holds what

| Key | Kind | Where it lives | What it does |
|---|---|---|---|
| **Root** | ECDSA P-384 plus ML-DSA-87 | offline, on the user's own machine, encrypted; never on a server or in CI | signs the keys below, each with an end date |
| **Release key** | ECDSA plus ML-DSA | offline, on the user's own machine: **the user signs each release by hand** (decided 2026-11-08) | signs each release's manifest (section 12) |
| **Directory key** | ECDSA plus ML-DSA | offline, beside the root | signs the relays directory (section 12) |
| **List key** | ECDSA plus ML-DSA | on the list's machine | signs each answer of `GET /v1/games` |
| **A relay's static key** | ECDH P-384 plus ML-KEM-1024 | on that relay's machine | proves the relay, in handshake A |
| **A player's identity key** | ECDH P-384 plus ML-KEM-1024 | made on first run, in the player's own LocalAppData folder, which never roams, sealed with Windows' DPAPI (section 4.1) | proves the player to a relay, in handshake A: the relay's bans, its limits by key and its password's attempt limits are by it |
| **A game identity** (added 2026-12-03) | ECDH P-384 plus ML-KEM-1024 | made fresh for each game from the operating system's randomness (a host's for each room, a joiner's for each join); in memory only, never on disk, wiped when the game ends | proves a host or joiner, in handshake B; a host's is its listing's id |
| **Session keys** | AES-256 per direction | memory only, wiped at the end (section 9) | seal the messages |

**Pinned in the game:** the root's public keys. There are two roots: the one in use, and the next one, made at the same time and kept offline apart. So a root can be replaced without the game being left with none.

**The game signs nothing.** A player's identity key (and a game identity, the same way) is ECDH plus ML-KEM, and it proves itself by key agreement and decapsulation (sections 6 and 8), never by a signature. The only signers are the root, the release key (the user, by hand), the directory key (offline), and the list key (on the list's machine). So the game verifies ML-DSA and ECDSA signatures, and never makes one.

### 4.1 A player's identity key at rest: DPAPI

This was Fourth's suggestion, and it's taken as the secure option: it's Windows' own, with no library.
- **How it's kept:** the private halves of the P-384 key and the ML-KEM decapsulation key (3,168 bytes) are sealed with `CryptProtectData`:
  - for **this Windows user only** (never `CRYPTPROTECT_LOCAL_MACHINE`);
  - with `CRYPTPROTECT_UI_FORBIDDEN`;
  - with the optional entropy `AVPX identity v2`.
  - The plain private keys exist only in memory while the game runs, and are wiped (`SecureZeroMemory`) when it ends.
- **Where it's kept:** the sealed blob and the public halves are one file, `%LOCALAPPDATA%AVPxidentity-v2.bin` (the folder from
  `SHGetKnownFolderPath` with `FOLDERID_LocalAppData`), laid out as `net_identity_file.h` says. A `-dev -secondcopy` game keeps
  `identity-v2-second-copy.bin` there, so two copies on one PC are still two players.
  - **Not the save folder,** because Windows often moves Documents into OneDrive and copies it to the player's other PCs, where the
    seal won't open. Each PC would make a new identity and copy it back, and two PCs would keep replacing each other's. LocalAppData
    never roams.
  - **Only the player's own file is read.** The file is opened once, and its owner is checked through that same handle
    (`GetSecurityInfo`) before a byte of it is read. Anyone else's file is refused. The reason: `CryptUnprotectData` opens a blob
    sealed with `CRYPTPROTECT_LOCAL_MACHINE` for any account on the machine, and the entropy is no secret, so a file planted by
    someone else, with keys they know, would otherwise open. The game writes the file owned by this user, with one entry in its
    access list, this user, and nothing inherited (a protected DACL).
  - **On the disk before it's in place:** a new file is written with `CreateFileW` and `FlushFileBuffers`, then moved over the old
    one in one step (`MoveFileEx`). After a power cut the file is either the old one or the whole new one, never one full of zeros,
    which would cost the player their identity and their approval.
- **What it protects against:** someone who copies the file, a backup, or the disk. Only the same Windows user can open it.
- **What it can't:** a program running as that same user can unseal the blob too, and so can malware with the user's rights. That's true of every key a program keeps for its user.
- **When it fails:** when `CryptUnprotectData` refuses, because the profile moved to another machine, the password was reset by an administrator, or the file is damaged. The game then:
  - makes a **new identity**;
  - throws the old blob away;
  - tells the player: "Your online identity couldn't be unlocked on this Windows account, so a new one was made. Friends who remembered your old one will see a new fingerprint."
  - It never tries anything else to get the old key back.

**Rotation:**
- The release and directory keys get one-year certificates from the root. The list key gets a 90-day certificate from the directory key.
- A relay's static key is in the signed directory, and changes with a new directory.
- A player's identity key changes only if they ask, and their friends then see a new fingerprint.

**Revocation:**
- The signed directory carries a list of revoked keys, each by the whole SHA-384 of its public key (section 8's rule: a machine compares the whole digest). The game refuses anything signed by one of them.
- A root is revoked only by a game update that pins the next root alone.

**Decided 2026-11-08: the user signs each release by hand,** on their own machine, with the release key offline. A CI secret was the first brief: any code that runs in that job can read it. The release workflow builds the files and the unsigned `manifest.txt`. The user checks it, signs it, and attaches `manifest.sig`, and only then is the release published.

## 5. Building blocks every handshake uses

These follow the Noise framework, revision 34 (noiseprotocol.org). The post-quantum part follows PQNoise (Angel, Dowling, Huelsing, Schwabe and Weber, ACM CCS 2022), where a KEM takes the place of a Diffie-Hellman for authentication. Rosenpass (a post-quantum handshake in front of WireGuard) is the precedent for using a KEM this way.

**The state:** `h`, the hash of everything said so far (the transcript, 48 bytes); `ck`, the chaining key (48 bytes); `k`, the current sealing key, if any; and `n`, a counter.

**The operations:**
- **MixHash(data):** `h = SHA-384(h || data)`.
- **MixKey(secret):** `ck, k = HKDF-SHA-384(salt = ck, input = secret)`, giving 48 then 32 bytes; `n = 0`.
- **EncryptAndHash(text):** `c = AES-256-GCM(k, nonce(n), aad = h, text)`; then `MixHash(c)`; `n += 1`. With no `k` yet, `c = text`.
- **DecryptAndHash** is the same backwards. A tag that fails ends the handshake.
- **Split():** two 48-byte secrets and two 12-byte IVs, one of each per direction, from `HKDF-SHA-384(salt = ck, input = empty, info = "AVPX split v2")`. A secret is never a key itself: every key for sealing is made from it (section 9).
- **nonce(n):** the 12-byte IV XOR (4 zero bytes, then `n` as 8 bytes little-endian).

**Tokens.** A Noise pattern is a list of these, done in order:
- `e`: send an ephemeral P-384 key, and MixHash it. The initiator also sends an ephemeral ML-KEM encapsulation key, and MixHashes that; a responder sends none, because what it needs is to encapsulate to the initiator's (`ekem`);
- `ee`, `es`, `se`: MixKey(ECDH of those two keys);
- `ekem`: encapsulate to the other's ephemeral ML-KEM key, send the ciphertext, MixHash it, and MixKey the shared secret;
- `skem`: the same, to the other's static ML-KEM key;
- `s`: send our static keys with EncryptAndHash.

The ECDH results and the ML-KEM secrets go into the same chain one after another, so every key after them depends on both: that's the hybrid.

**The start:**
- `h = SHA-384(the protocol name)` and `ck = h`.
- The names are `AVPX_pqIK_P384+MLKEM1024_AESGCM_SHA384_v2` (handshake A) and `AVPX_pqXX_P384+MLKEM1024_AESGCM_SHA384_v2` (handshake B). (Handshake A was `AVPX_pqNK_...` until 2026-11-09, when it became pqIK: section 6. A different name starts a different `h`, so the two can never be taken for each other.)
- Then MixHash(the prologue), and the pattern's pre-messages, exactly as section 5.1 writes them.

**Big messages over UDP.** Handshake messages are 1.6 to 3.4 KB, more than a datagram should carry. Each is cut into fragments, and **every handshake datagram, either way, is exactly 1,200 bytes**: the smallest size the internet carries whole, as QUIC also uses.

| Bytes | Field |
|---|---|
| 0-3 | `AVPR` (to the relay), or `AVPE` (handshake B, end to end, either way) |
| 4 | version, 2 |
| 5 | kind (section 6 and section 8) |
| 6 | this fragment's number, from 0 |
| 7 | how many fragments, 1 to 5 (`kMostFragments`, section 17) |
| 8-15 | the handshake's id: 8 random bytes the initiator chose |
| 16-31 | the cookie (to the relay), or 0 |
| 32-33 | the whole message's length |
| 34-35 | where this fragment starts in it |
| 36-1199 | up to 1,164 bytes of the message, then 0 |

### 5.1 The byte-exact choices (settled 2026-11-09 with Primary, the Java server, and Fifth, the game)

Every implementation must make the same bytes. Where Noise leaves a choice, or where this differs from Noise, it's written here.
1. **MixKey's HKDF:** HKDF-SHA-384 (RFC 5869) with salt `ck`, input the secret, and **empty info**, giving 80 bytes: the new `ck` (48), then `k` (32). That's exactly Noise's two-output HKDF.
2. **The handshake's nonce,** before Split: the IV is 12 zero bytes, so the nonce is 4 zero bytes, then `n` as 8 bytes **little-endian**. **Noise itself writes `n` big-endian for AES-GCM; this differs on purpose, the same as section 9's sealed datagrams. Don't "fix" it.**
3. **Split's 120 bytes,** from HKDF-SHA-384(salt `ck`, input empty, info "AVPX split v2"), in this order: the secret initiator-to-responder (48), the secret responder-to-initiator (48), the IV initiator-to-responder (12), the IV responder-to-initiator (12).
   - **Changed 2026-11-09, before any tester's build** (Secondary's reads of the game's and the server's code, finding 2.1 of each). Split gave two 32-byte keys, and epoch 0 sealed with that key while every later epoch's key was made from it: one key with two jobs, an AES-GCM key and an HKDF key. There's no known attack, but key separation rules it out, and it costs nothing to avoid. A secret is now only ever an HKDF key, and it's 48 bytes, the hash's own length, as RFC 5869 asks of a pseudorandom key (it was 32: HMAC takes that safely, but it showed the key wasn't made for the job). The Java server, the game and every sealed vector change together.
4. **Handshake A's prologue:** the region's name in ASCII, then one 0 byte (one MixHash).
5. **Handshake A's pre-message `<- s`,** as Noise IK has it: after the prologue, MixHash(the relay's static P-384 key, 97 bytes), then MixHash(its static ML-KEM-1024 encapsulation key, 1,568 bytes). The prologue holds no keys, so nothing is hashed twice.
6. **The `e` token:** the initiator does MixHash(its ephemeral P-384 key, 97), then MixHash(its ephemeral ML-KEM encapsulation key, 1,568), two calls. A responder does the first only. A1's bytes, in order: e's P-384 key (97), e's encapsulation key (1,568), the ciphertext to the relay's static key (1,568), the game's static keys sealed (1,665 + 16), the tag (16): 4,930 in all (`kA1Bytes`). A2's: e's P-384 key (97), the ciphertext to the game's ephemeral key (1,568), the ciphertext to the game's static key (1,568), the session id sealed (8 + 16): 3,257 (`kA2Bytes`).
7. **ECDH's output** is the shared point's x coordinate, 48 bytes, as Java's and CNG's ECDH give it. **Every P-384 key received is checked to be on the curve, and not the point at infinity, before it's used.**
8. **Epochs** (section 9) **apply to the sealed control channel too.** Epoch e's key, from 0, is HKDF-Expand(Split's secret for that direction, "AVPX epoch v2" || e as 4 bytes little-endian, 32). Epoch 0 is made the same way as every other: no epoch seals with the secret itself. The IV stays Split's. The counters start at 0 in each direction.
9. **A0 (COOKIE_ASK) and A3 headers:**
   - A0 is fragment 0 of 1, length 0, offset 0, cookie 0.
   - A3 is fragment 0 of 1, length 16, offset 0, and carries the cookie again, checked with no memory as for A1, so a forged A3 costs nothing. The relay finds A3's handshake by its id, and checks it came from A1's address and port.
10. **Fragments are read only one way:**
    - every fragment but the last is exactly 1,164 bytes of the message;
    - fragment k starts at k x 1,164;
    - the count is ceil(length / 1,164), 1 to 5 (`kMostFragments`; only A1 needs 5), and every fragment carries the same length and count;
    - every byte after the part is 0.
    - Anything else is refusal 6.
11. **Inside the sealed channel, version 1's inner cookie round goes:** the handshake's cookie already proved the address, so HOST_OPEN and JOIN are taken without one. **ECHO goes too:** the A0/A0' round trip is the timing echo (1,200 bytes asked, 64 answered, nothing kept), so the host times each relay without a handshake.
12. **The limits on handshakes are kept by address and port,** not by address alone. Behind carrier-grade NAT, many homes share one address, and those are the players the relay exists for. One handshake being put together, and 2 a second (4 at once), per address and port; a ceiling of 16 at once per address; 1,000 at once in all (section 17). **Sessions are capped per address, at 64,** more than handshakes, because a session lasts far longer than a handshake, and many homes behind one carrier's NAT share an address. Handshakes waiting for A3 count as sessions.
13. **The replay window is 1,024 messages, one per direction:** behind the highest counter taken from the other side. Counters count messages, never fragments. The relay's sealed answers stay exactly 104 bytes.
14. **The test vectors** (section 15) are made by a Java tool, and fix whole handshakes: A1, A2 and A3 as bytes, and every `h` and `ck`, with seeded randomness given to ML-KEM's key generation and encapsulation. A Java test makes the file again and fails if it differs. **Each side draws its random values in the order they first appear in its own messages,** so the seeds fix the same bytes in every implementation. For B: the joiner draws e's P-384 key, e's ML-KEM key, `nJ` (its commitment ends B1), then B3's encapsulation; the host draws e's P-384 key, B2's encapsulation, B4's encapsulation, then `nH` (B4's sealed part comes after its ciphertext). ProVerif's order of `new` means nothing, so the models don't say this.
15. **"The transcript" is `h` after the last handshake message:** after A3 for handshake A, after B5 for handshake B. That's Noise's own handshake hash. It's what a handshake gives back with its two keys, what the test vectors hold as each handshake's transcript, and what the check code (section 8) is made from. The Java server already does this (HandshakeA's Keys.transcript); settled 2026-11-09 from Primary's read of the model.
16. **ML-DSA signs and checks with the empty context.** JDK 25's ML-DSA has no way to give a context: it signs and verifies with the empty one only, and exposes no lower-level call to build FIPS 204's message any other way (measured by Primary on the pinned JDK, 2026-11-09). The separation a context would give is already in the signed message: `D = SHA-384("AVPX <what> v2" || the bytes)` starts with the words, so a signature over one kind of thing can't be taken for another. This is FIPS 204's own pure ML-DSA with an empty context, which the game can do too. NIST's and Wycheproof's test cases with a non-empty context can't be checked by Java 25's ML-DSA; the Java tests name them as such, never skip them silently.
17. **Handshake B's prologue** is three MixHashes, in this order:
    - the region's name in ASCII, then one 0 byte (as A's);
    - the joiner's relay port, as 2 bytes little-endian (the joiner has it from JOIN_PORT, the host from NEW_JOINER);
    - the host's id as the listing gives it, 48 bytes (section 8). The server's side mixes it since 2694c87, with handshake B's vectors made again; the game's, with its beta.2 handshake B. In proofs/pqxx.pv the prologue's `fp(...)` stands for it: a one-way function of the host's two public keys, the same to the model at 16 bytes or 48.
    There's no pre-message: XX has none. The region binds B to the relay as well as to the port, at no cost. Settled 2026-11-09 with Primary; proofs/pqxx.pv has the same three.
18. **Handshake B's datagrams** are `AVPE` both ways, never the relay's `AVPR`. They use kinds 16 to 20, the handshake id the joiner chose, a cookie of 16 zero bytes (the relay checks none), and point 10's fragments. On a joiner's port the relay passes them on unread (section 7).
19. **The check code, committed before it's made.** Each side puts in 32 random bytes that the other can't see until it's too late to steer the code:
    - **B1** ends with the joiner's commitment, `SHA-384(nJ)` (48 bytes), where `nJ` is the joiner's 32 random bytes. It is MixHashed after e's two keys.
    - **B4's** EncryptAndHash carries the host's 32 random bytes, `nH`, in place of empty.
    - **B5's** carries `nJ`. The host checks `SHA-384(nJ)` against B1's commitment, and ends the handshake if they differ (refusal 21).
    - **The code** is HKDF-SHA-384(salt = the transcript, `h` after B5; input empty; info "AVPX check code v2"), 8 bytes, read as an unsigned 64-bit number, little-endian, then taken mod 1,000,000 and shown as 6 digits with leading zeros. With 8 bytes, the remainder's bias is too small to matter (under 1 in 10^13).
    - **Why the commitment:** made from the transcript alone, the code could be ground by someone in the middle. On one of its two sides, it's always the last to add randomness (its B4 to the joiner, or its B3 to the host). So it could try a million values in the seconds a handshake allows, until both screens showed the same 6 digits. With the commitment, every choice it can make is fixed before the value that decides each side's code is shown: `nJ` on the joiner's side, which it saw only as a hash; `nH` on the host's side, which comes after its last move. So one handshake is one try, at one in a million, and a failed try is seen. This is ZRTP's commit-then-reveal (RFC 6189), for the same reason.
    - Settled 2026-11-09, by Third, on Tao 1 grounds, when Primary asked for the code's exact form.
20. **Split's info for B** is the same `"AVPX split v2"` as A's. The two never collide: each starts from the hash of its own protocol name.
21. **Handshake A's `s` (A1):** one EncryptAndHash of the game's two static public keys, one after the other: the P-384 key (97 bytes, 0x04 then X then Y), then the ML-KEM-1024 encapsulation key (1,568). Those are net_identity.h's 1,665 public bytes, the same bytes the access request sends (PROTOCOL.md). It's sealed under the `k` that A1's `skem` made, at nonce 0. The player's id is section 8's, of those same 1,665 bytes. The relay checks them in section 6's order: the P-384 key on the curve and not the point at infinity, and the ML-KEM key passing FIPS 203's encapsulation key check (refusal 23), then the id approved (refusal 22). Both come before `ss`. Then `ss` is MixKey(ECDH(the game's static P-384 key, the relay's static P-384 key)), and A1 ends with an empty EncryptAndHash under the `k` `ss` made, at nonce 0. Settled 2026-11-09 by Third, for server #24.
22. **Handshake A's A2 tokens,** in order: `e` (MixHash of the relay's ephemeral P-384 key only, point 6), `ee`, `se` (MixKey(ECDH(the relay's ephemeral key, the game's static P-384 key))), `ekem` (to the game's ephemeral ML-KEM key), `skem` (to the game's static ML-KEM key: its ciphertext is MixHashed, then MixKey of its secret), then EncryptAndHash(the session id) at nonce 0. A3 is then an empty EncryptAndHash at nonce 1, under that same `k`. Each ciphertext is MixHashed before its secret is mixed in, as section 5's `ekem` and `skem` say.

## 6. Handshake A: a game and its relay (pattern pqIK, hybrid)

**Decided 2026-11-09 (server #24, by PO for the owner, with Primary and Fourth):** a version 2 relay takes only approved players,
and a player proves who they are by key agreement, in this handshake. Their identity key (section 4) is the initiator's static key.
The pattern is Noise IK, made post-quantum as PQNoise does (pqIK). Before that it was pqNK, with the player anonymous. The game signs
nothing: it proves its static keys by an ECDH only it can do, and by decapsulating an ML-KEM ciphertext only it can open.

The game knows the relay's static keys before it says anything (section 12, or 12.1 until the directory exists). Each side is proved
to the other: the relay to the game by A2, and the game to the relay by A3.

| Step | From, to | Kind | Holds | Size |
|---|---|---|---|---|
| A0 | game to relay | 1 COOKIE_ASK | the handshake id; the rest of the 1,200 bytes 0 | 1 datagram |
| A0' | relay to game | 2 COOKIE | a 64-byte answer: `AVPR`, 2, kind 2, 0, the id (8), the cookie (16), 0 | 64 bytes |
| A1 | game to relay | 3 | tokens `e, es, skem, s, ss`, then an empty EncryptAndHash: e (97 + 1,568), the ML-KEM ciphertext to the relay's static key (1,568), the game's static keys sealed (1,665 + 16), the tag (16) | 4,930 bytes: 5 datagrams |
| A2 | relay to game | 4 | tokens `e, ee, se, ekem, skem`, then EncryptAndHash(the relay's 8-byte session id): e (97), the ML-KEM ciphertext to the game's ephemeral key (1,568), the ML-KEM ciphertext to the game's static key (1,568), 8 + 16 | 3,257 bytes: 3 datagrams |
| A3 | game to relay | 5 | an empty EncryptAndHash: the game's key confirmation | 16 bytes: 1 datagram |

**The tokens, in order** (section 5 says what each does; 5.1 points 6, 21 and 22 give the bytes):
- **A1:** `e`, then `es` (the game's ephemeral and the relay's static ECDH), then `skem` (an encapsulation to the relay's static
  ML-KEM key), then `s` (the game's two static public keys, sealed under the key those two made), then `ss` (the game's static and
  the relay's static ECDH), then an empty EncryptAndHash under the key `ss` made.
- **A2:** `e`, then `ee`, then `se` (the relay's ephemeral and the game's static ECDH), then `ekem` (an encapsulation to the game's
  ephemeral ML-KEM key), then `skem` (an encapsulation to the game's static ML-KEM key), then EncryptAndHash(the session id).

**What proves what:**
- **The relay, to the game:** `es` and A1's `skem`. Only the holder of the relay's static ECDH and ML-KEM keys can make the A2 that
  comes back, as before.
- **The game, to the relay, classically:** `ss` in A1 and `se` in A2. Only the holder of the game's static P-384 key can make A1's
  last tag, and A3's.
- **The game, to the relay, post-quantum:** A2's `skem`. Only the holder of the game's static ML-KEM key can decapsulate it, so only
  they can make A3's tag. So a game is taken as the player whose keys A1 named only at A3, or at the first sealed message standing in
  for a lost A3, and never at A1. Someone who could break ECDH alone could make A1's tags for another's key, but never A3.
- **Forward secrecy:** `ee` and `ekem`, as before.
- **Key confirmation:** A2's tag is the relay's, and A3's is the game's. Nothing else may be sent before both.

**Who may come in: an open relay, or approval (legacy).** A version 2 relay is open by default (settings `"access": "open"`, added
2026-12-02): any player's key that its ban list doesn't name, by the key or by its per-server alias, with the caps section 17 lists for
a relay anyone can reach. Handshake A is the same pqIK either way: an open relay only answers yes at check 2 below for any key not
banned. **Open mode's model is written but not yet proved:** its pattern is section 14's "An open relay", and its models are
`proofs/pqik-open.pv` and `proofs/alias.pv`. Proving them is a gate before any community release; until ProVerif has run them, open
mode rests on the code's tests.
- **Approval, as below, is legacy** (`"access": "approved"`): games since 2026-12-02 show no access code, so a relay that approves
  players takes no new one.
- The relay keeps, for each approved player, their id and fingerprint (section 8) and the owner's note of who it is, and nothing
  else about them. They come from the access requests the owner approved (PROTOCOL.md,
  `POST /v1/access-requests`).
- **The checks on A1, in this order, right after A1's `s` opens:**
  1. the P-384 key is on the curve and not the point at infinity, and the ML-KEM key passes FIPS 203's encapsulation key check
     (refusal 23);
  2. the id of those 1,665 bytes, the whole SHA-384 of section 8, is an approved player's (refusal 22); on an open relay, one its ban
     list doesn't name, by the id or by its alias (refusal 22 too). Never the 16-byte fingerprint alone (section 8 says why): the
     fingerprint is for people, in the access code and the decisions of the server's owner.
  Either refusal comes before `ss`, before any session is kept, and before A2's work.
- A refused game is answered with nothing, like every refusal (section 16). Its player learns their state from the list, not from
  the relay. No answer differs, and what the time taken could show, the list already tells anyone with the keys: an A1 naming an
  approved key, sent by someone without its private halves, goes one ECDH further (`ss`) before its tag fails (refusal 8) than an
  unapproved one (refusal 22). But such an A1 needs the player's whole public keys, which only their co-players have (handshake B),
  and anyone holding them can ask `POST /v1/access-requests` for that key's state anyway. So the relay tells no one more than the list
  does.
- **One relay, one list, for now (a known limit):** the approved set is the list's own store, on the relay's machine. On nyc3 the list
  and the relay are one program, so one store serves both. A relay on another machine never sees the requests or the owner's
  decisions, so it would take nobody. Before a second machine's relay takes players, the way the approved ids reach it is
  written here first: signed by the owner, or put on each machine by his approval kit.
- **A revoked player** can start no new handshake, and every session of theirs that's open ends, seats and rooms included, as soon
  as the relay applies the revoke: at its next turn after the owner's decision. A1 checks the approved set as the last decision left
  it, never an older copy.

**What the relay learns, said plainly:** an approved player's sessions can be linked to each other, because each names the same
static keys. Before, they couldn't. The relay keeps no record of a session's player beyond the session itself, and its log has counts
only, never an id or a fingerprint. The approved list holds the id, the fingerprint and the note.

**Who else learns it:**
- **Someone watching the network:** not the player's identity, because `s` is sealed under keys from `es` and `skem`, which need the
  relay's static keys.
- **Someone who later gets the relay's static keys,** and kept a recording: they can open A1's `s`, and learn which player it was.
  That's IK's known limit, so pqIK hides the player from everyone but the relay, and not after the relay's keys are lost.
- **The game traffic stays secret even then:** `ee` and `ekem` keep forward secrecy, as section 13 property 3 says.

**No amplification:**
- **A0':** 64 bytes, answering a 1,200-byte ask.
- **The cookie:** HMAC-SHA-384 of the address, the port, a 10-second slot and the handshake id, cut to 16 bytes, as PROTOCOL.md section
  3 describes. Every A1 datagram carries it, and **the relay checks it, with no memory, before it keeps a single byte**.
- **What the relay keeps:** one handshake being put together per address and port, at most 6 KB (5 fragments of 1,164), for at most
  2 s; at most 16 at once from one address, and 1,000 at once in all (section 5.1, point 12).
- **When the expensive work starts:** ML-KEM and ECDH work happens only when the whole of A1 is in.
- **The datagram rule:** for any handshake, the relay never sends more datagrams than it was sent, and all of them are the same size:
  5 in, 3 out.

**Losses** (every timer is in section 17):
- The game sends A1 again if no A2 comes in 0.5 s, then waits 1 s, 2 s and 4 s, and then gives up with the reason "the relay doesn't
  answer". A player who isn't approved sees that too. Their game knows their state from the list, and says that instead when it can.
- The relay keeps its A2 bytes for 10 s, keyed by the handshake id and the hash of A1. An A1 that comes again gets **the same A2, byte
  for byte**: never a fresh one, which would make a second set of keys.
- If A3 is lost, the game's first sealed message (section 7) counts as its confirmation.

**How the relay takes A3** (settled 2026-11-09 from Primary's relay side):
- A3 is an empty EncryptAndHash, so its 16 bytes are fixed by everything before it. The relay works them out when it makes A2, and
  compares A3 with them in constant time. With pqIK, that comparison is also the proof that the game holds its static ML-KEM key.
- It takes the keys, and the player A1 named, on that comparison or, if A3 was lost, on the first sealed message that opens under
  them. **Either one must come from A1's own address and port.** The cookie alone doesn't tie A3 to A1's sender: anyone on the path can
  ask for a cookie for their own port with the game's handshake id, which travels in the clear, and then copy the game's A3. Anything
  else is refusal 18.
- Until then, the handshake waits for at most 10 s (as long as its A2 is kept), and counts as a session in section 17's limits.

## 7. The sealed control channel (game and relay)

Every control message of PROTOCOL.md (the 64-byte HOST_OPEN, JOIN, hellos and the rest, types 1 to 15) now travels sealed, and so does type 16, PASSWORD, which never travels any other way:

| Bytes | Field |
|---|---|
| 0-3 | `AVPR` |
| 4 | 2 |
| 5 | kind 32, SEALED |
| 6-7 | 0 |
| 8-15 | the relay's session id, from A2 |
| 16-23 | the counter, 8 bytes little-endian |
| 24-87 | the 64-byte message of PROTOCOL.md, sealed |
| 88-103 | the tag |

**104 bytes every time, questions and answers alike,** so no answer is bigger than its question. Bytes 0-23 are the AAD. The nonce comes from the counter (section 5).

- **Tokens, tickets, passes and codes are never seen on the path again.** That closes PROTOCOL.md's first two known limits.
- **The hellos on a joiner's port are sealed too,** under the sender's session. A sealed hello from a new address that passes its tag moves that end there, which is how NAT rebinding keeps working.
- **The relay still never answers anything that fails its tag,** and counts it.
- **On a joiner's port, a version 2 relay passes on only three things:** sealed game datagrams (`AVPG`, at least 28 bytes, which is section 9's overhead, and at most the relay's 1,500), handshake B's datagrams (`AVPE`, exactly 1,200 bytes: section 8), and sealed hellos. Anything else is dropped, counted and never answered (refusal 19): no plaintext, ever (section 9).
- **How long a session lasts** (section 17): while something holds it (a host's session while its game is open; a joiner's session while either end of its port is in use), or otherwise 60 s after the last message that opened under it. A joiner's session goes quiet after READY, but it's still needed for a sealed hello if its NAT moves it, so being held counts. A session nothing holds must end, or a busy relay would fill its table in a day. And never past 24 hours, 2^32 messages, or 65,536 failed tags.
- **A relay's password** (added 2026-12-02: a server for friends only). A relay whose settings hold one asks every session for it before that session may host or join:
  - The game sends PASSWORD (PROTOCOL.md section 2, type 16) on the control port. The relay hands it to a thread of its own, since PBKDF2 at the relay's rounds takes up to about a second of one core (at 600,000 rounds: 116 ms on a fast desktop core, about 1.1 s on a machine with one virtual core), which the relay's one thread can't wait for, and takes the verdict at its next turn, about once a second.
  - Right, and the session may host and join. Wrong, and the session ends (refusal 24). Until then its HOST_OPEN and JOIN are dropped (refusal 25), and the game's own retries carry them once the check is done. One guess a session: the game sends PASSWORD again before each retry, in case one was lost, and every one after the first is dropped (refusal 27), the session kept.
  - Nothing of it is ever answered, so a wrong password looks like any other refusal. Every guess costs the same work, and the two hashes are compared in the same time whatever they hold.
  - The relay keeps only the password's salt (16 random bytes), its rounds (100,000 to 600,000, which the tool makes: more would keep a friend waiting behind the other checks past the 15 s a session has to hold a game) and its PBKDF2-HMAC-SHA256 hash, made on the relay's machine by `java/tools/MakeRelayPassword.java`: never the password. A password is 12 to 52 printable ASCII characters, one byte each, so the game, the tool and the relay hash the same bytes; at least 12, because it's the only wall a friends-only server has.
  - Guessing is limited (section 17). Wrong guesses: 3 a minute from one address, and from one key, and 12 from one network, an IPv4 /24, so one rented block can't spend everyone's (a right one is given back to each, so friends behind one router all come in). Every guess: 0.4 a second from everyone (one every 2.5 s), 4 at once, and at most 3 waiting for their check. Past any of them the session ends (refusal 26), so another guess costs a whole handshake A. A key over its own limit is named in the log by its alias on that server; one that met an address's, a network's or everyone's limit isn't, as a fair friend can.
  - If a check ever throws (nothing the settings take can make one), the server writes one line and stops, for systemd to start it again, rather than turning every player away unseen.
  - `GET /v1/relay-keys` says `"password": 1` for such a relay (section 12.1), so the game asks the player for it before it joins.

## 8. Handshake B: a joiner and its host, end to end (pattern pqXX, hybrid)

This runs on the joiner's relay port after READY, from game to game. The relay forwards these datagrams as it forwards any game packet: it can't read them, and it never answers them. Each player makes a game identity for each game (section 4, added 2026-12-03): a host one for each room, a joiner one for each join. B's static keys `s` are the game identity's, never the player's lasting identity key, which only handshake A uses. A player's **id** (of a game identity here) is the whole of `SHA-384("AVPX-ID-2" || its P-384 key || its ML-KEM key)`: the 9 ASCII bytes of "AVPX-ID-2" with nothing after them, then the raw keys as they travel (97 bytes, then 1,568). It's 48 bytes, written as 96 hex digits. Its **fingerprint** is the id's first 16 bytes, written as 32 hex digits: the short form, for people. The host's id goes in its listing (version 2 of the list).

**Ids and fingerprints: whatever a machine compares is the whole id** (decided 2026-11-09, by PO with Primary and Third). Only what people read stays short: the fingerprint a player is shown, and the access code made from it (PROTOCOL.md).
- **Why:** to pass as someone, it's enough to make a key pair of your own whose digest matches theirs: a second preimage. Against 16 bytes that's 2^128 tries, but only about 2^64 for a quantum search, below the rest of this design (ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384 are CNSA 2.0's level 5). Against the whole 48 bytes it's 2^384, and about 2^192. It matters most at the relay: pqIK proves the key in `s`, not the person, so a key pair made to match an approved player's 16 bytes could finish A3 as them.
- **The three places, what each costs, and when each is built:**
  1. **The approved players** (section 6): the store keeps each one's id, and the relay compares A1's `s` by it. The fingerprint stays for the access code and the owner's decision files. Cost: 96 more hex digits a record. Primary, 2026-11-09.
  2. **A relay's keys against the game's setting** (section 12.1): the setting names the relay's whole id, 96 hex digits. Cost: a longer `-dev` line, copied as MakeRelayKeys prints it. Fifth (the game's setting) and Primary (MakeRelayKeys and the vectors).
  3. **The listing's host against the keys in B2** (this section): the listing carries the host's (game) id in place of its fingerprint, and handshake B's prologue mixes the id (5.1 point 17). Cost: 55 more bytes a listed game, so `GET /v1/games`' worst case goes from 46,011 to 51,511 bytes and its cap from 48 KB to 56 KB (PROTOCOL.md). Handshake B's vectors change with it. **Built on the server's side** (2694c87: the listing's `id`, the 56 KB cap, B's prologue, and the vectors, now sha256 06b40f26...); the game's side in beta.2's handshake B.
  Until all three are built, SERVER-BLOCKERS.md item 6 keeps every tester off.

| Step | From, to | Kind | Tokens | Size |
|---|---|---|---|---|
| B1 | joiner to host | 16 | `e`, then the joiner's commitment (5.1 point 19) | 1,665 + 48 = 1,713 bytes: 2 datagrams |
| B2 | host to joiner | 17 | `e, ee, ekem, s, es`, then EncryptAndHash(empty) | 97 + 1,568 + (1,665 + 16) + 16 = 3,362 bytes: 3 datagrams |
| B3 | joiner to host | 18 | `skem, s, se`, then EncryptAndHash(empty) | 1,568 + (1,665 + 16) + 16 = 3,265 bytes: 3 datagrams |
| B4 | host to joiner | 19 | `skem`, then EncryptAndHash(`nH`, the host's 32 bytes for the check code) | 1,568 + (32 + 16) = 1,616 bytes: 2 datagrams |
| B5 | joiner to host | 20 | EncryptAndHash(`nJ`, the joiner's 32 bytes, which its commitment in B1 promised) | 32 + 16 = 48 bytes: 1 datagram |

**Who is proved to whom:**
- **The host to the joiner:** by `es` (classical) and the joiner's `skem` to the host's static ML-KEM key (post-quantum). The joiner also checks that the id of the static keys in B2 matches the listing's (the whole id: see above). If it doesn't, nothing more is sent, and the reason is "this isn't the host the list named".
- **The joiner to the host:** by `se` and the host's `skem` to the joiner's static key. A joiner's id is new for each game, so a host can't follow a joiner from game to game; bans are the relay's, by the lasting key in handshake A.
- **Key confirmation:**
  - B4's tag is the host's: the joiner sends no game byte before B4 checks.
  - B5's tag is the joiner's, made after the host's `skem` to the joiner's static ML-KEM key. Before B5, the host had proof only of the joiner's classical key (from `se`, in B3's tag). So the host sends no game byte before B5 checks.
  - That's **mutual authentication, classical and post-quantum, before any game byte**.

**The check code:**
- Both screens show **6 digits made from the transcript** (exactly as 5.1 point 19 writes it), the same on both only if no one is in the middle. **It's always shown on the join screen** (decided 2026-11-08).
- Two players who read them to each other (voice, chat) catch even a list that lied about the host's id.
- **One handshake is one try, at one in a million,** and a failed try is seen. That holds only because of the commitment in B1: without it, someone in the middle could steer both codes to match (5.1 point 19 says how, and why the commitment stops it).

**Losses:** the same rule as handshake A. The joiner resends B1 and B3 on the same schedule. The host keeps its B2 and B4 for 10 s and sends them again byte for byte. **B5 can't be stood in for,** unlike A3, because it holds `nJ`, which the host needs for the check code. So the joiner sends B5 again on the same schedule until the host's first sealed datagram comes in, which the host sends only once B5 has checked.

**How often a host starts B** (added 2026-11-09, from Primary's read of the game's wiring): each B the host starts costs it a B2's work (an ML-KEM encapsulation and two P-384 agreements), and a B that fails frees its place. So a port the relay has named (`NEW_JOINER`) starts at most 3 handshakes until it's named again, and a host starts at most 4 a second from all its joiners' ports together. One joiner can't make the host's game stutter by starting B over and over.

**A known limit** (added 2026-11-09): the host takes the first whole B1 that comes for a joiner's port, and drops a later, different one. Someone who can put the relay's address and that port on a datagram to the host's own NAT mapping (a forged source, which also needs the host's public address and port) could get a well-formed B1 in first, so the real joiner's B times out ("the host doesn't answer"), and the joiner can try again. They can't finish B: B2 goes through the relay to the joiner the relay has bound. So it's a join denied, never a join taken. Someone on the path between them could deny it anyway, by dropping the packets.

## 9. Sealed game traffic (every ENet datagram)

After the handshake (B4 checked on the joiner's side, B5 on the host's), every datagram the game's ENet sends goes as:

| Bytes | Field |
|---|---|
| 0-3 | `AVPG` |
| 4-11 | the counter, 8 bytes little-endian |
| 12 to end - 16 | the ENet datagram, sealed |
| last 16 | the tag |

- **The overhead is 28 bytes,** so ENet's 1,400-byte packets become 1,428 bytes, under the relay's 1,500. Bytes 0-11 are the AAD, and the nonce comes from the counter.
- **Keys:** one per direction, from Split(), then changed by counter:
  - **an epoch is 2^20 datagrams**, and every epoch's key, epoch 0's too, is `HKDF-Expand(that direction's secret, "AVPX epoch v2" || the epoch, 4 bytes, 32 bytes)`. The secret is Split's 48 bytes for that direction, and nothing ever seals with it (5.1 point 3);
  - both sides change at the same counter with no message, and each key seals at most 2^20 datagrams, far below the limits RFC 8446 section 5.5 sets for AES-GCM;
  - **a session ends after 2^32 datagrams either way, or 24 hours,** and a new handshake starts. At 60 packets a second, the counter limit is about 2 years away, so in practice it's the 24 hours.
  - **Nothing is forward-secret inside a session, said plainly.** Each direction's secret lives as long as its session, and every epoch's key is made from it. So a copy of one side's memory, taken during a session, gives every epoch of that session, the ones already sent as well as the ones to come. What bounds that is the session's own end: 24 hours, or 2^32 datagrams, then a new handshake with new ephemeral keys, which the copy doesn't help with. Sessions before it, and after it, stay secret (section 13 property 3).
- **The replay window: 1,024 datagrams,** as a bitmap behind the highest counter seen. Anything older, anything seen already, and any tag that fails is dropped, counted, and never answered. After 65,536 failed tags in one session, the session ends ("too many bad packets").
- **No plaintext, ever.** Before the handshake has finished, and after a failure, no game byte is sent. There's no switch to turn sealing off.
- **Padding game packets to fixed sizes: no, for now.** Packet sizes would show roughly what's going on (a firefight, a chat line's length). That's worth little to anyone, and padding to buckets would nearly double the relay's traffic. The handshake already uses only one size. This can be revisited.
- **Wiping keys at the end:**
  - the game: `BCryptDestroyKey`, then `SecureZeroMemory` on every buffer that held a key or a secret;
  - Java: `Arrays.fill` on every array of ours, and `destroy()` where a key class has it.
  - **A known limit, and not a small one:** Java leaves copies of keys that the server can't wipe, and a busy relay makes them all the time. Named (Secondary's read of the server's code, finding 6.3):
    - every AES-GCM seal or open, and every HMAC, makes a `new SecretKeySpec(key, ...)`, which copies the key (`Gcm.java`, `Hkdf.java`), and the `Cipher` and `Mac` keep their own key schedules;
    - every ML-KEM encapsulation and decapsulation gives a `SecretKey` object; `getEncoded()` gives the server a copy to wipe, but the object keeps its own (`MlKem.java`);
    - every ephemeral P-384 `KeyPair` the relay makes for A2, and its static keys, are JDK key objects that can't be destroyed (`HandshakeA.java`).
    Each lives until the garbage collector takes it, and nothing says when. So a memory dump of a running relay holds many recent keys, not one or two. That's true of every server written in Java. The game, in C++, wipes all of its own.

## 10. Proving the host: a PAKE, or a signed identity

| | (a) A PAKE (CPace, or SPAKE2 of RFC 9382) keyed on a secret both know | (b) A host identity, its id in the listing, and the check code (section 8) |
|---|---|---|
| What it proves | that both know the game's password, with nothing the relay or list can use to guess it | that the host holds the identity whose id the joiner was given |
| What it needs | **a secret the players share beforehand.** A listed public game has none: its code is public, and a PAKE keyed on a public value proves nothing | nothing beforehand |
| Post-quantum | no standard post-quantum PAKE exists yet (still research) | yes: ML-KEM inside the handshake |
| Code | CNG has no raw curve arithmetic, so the game needs a library built from source (such as Monocypher, one C file) | CNG only (plus section 3's choice) |
| Weak spot | none, if the password is good | a lying list can swap the id. The signed list answers (section 12) and the check code catch that |

**I recommend (b) for every game, now.** Later, for private games with a password, add (a) as well: CPace run *inside* the finished pqXX channel, so the password is protected by the post-quantum keys and adds a second factor. A post-quantum PAKE waits until one is standardised.

## 11. Proofs after the handshake (inside the sealed channel)

### 11.1 Key confirmation
This is already in the handshakes: A2 and A3, and B3, B4 and B5. Each is a **challenge-response proof of possession**: a tag only the holder of the keys can make, over a transcript that's fresh for this session. It reveals nothing about the keys, and it can't be replayed, because the transcript differs every time.

### 11.2 "Guess my bit": a fair coin, by commit and reveal
1. Each side picks 32 random bytes `r`, and sends `C = SHA-384("AVPX coin v2" || h || its role || r)`. `h` is the handshake's transcript hash, so a commitment can't be carried into another session.
2. Once each side has the other's `C`, each sends its `r`. Each checks the other's `r` against its `C`; a mismatch ends the game, with the reason "the coin was cheated".
3. The coin is `SHA-384("AVPX coin out v2" || h || r of the host || r of the joiner)`. It seeds what both must share, such as who starts.

**The known limit, and the rule for it:** whoever reveals second can see the result and quit instead. No two-party coin flip can stop that (Cleve, 1986). So **a side that doesn't reveal within 5 s loses the flip**, and the game goes on as if the other side won.

### 11.3 "Battleship": both have the same files, with no file sent
1. Each side sends the other a fresh 32-byte challenge `n`.
2. The answer covers three groups: the game's program files, the shared data, and this level's files. For each group, the answer is `HMAC-SHA-384(key = HKDF(h, n, "AVPX files v2"), the file names and **their bytes**, in sorted order)`.
3. The asker works out the same over its own files and compares. A mismatch refuses the join, with the exact reason ("the game files differ", "the data differs", "this level's files differ").

**What it proves, and doesn't:**
- **Why the bytes, and not the manifest's hashes:** the manifest's hashes are public, so an answer made from them proves nothing. Made from the bytes, the answer needs the files in hand, now.
- **It reveals nothing but the match:** the key is new each time, so an answer says nothing about the files and can't be kept for later or worked out in advance.
- **Why not a zero-knowledge proof system (a zk-SNARK, or "ZK Battleship")?** Those prove things about data the checker doesn't have. Here both sides have the files, and the only question is whether they match, which a keyed hash answers exactly. A SNARK would bring a large third-party library to answer a question we don't have.
- **The limit, again (section 1):** a cheater with an unchanged copy can answer from it. This catches mismatches, not a determined cheater.

## 12. Signed files: the release manifest, the relays directory, the list's answers

**The rule for every signature:** an ECDSA P-384 signature and an ML-DSA-87 signature, both over the same 48-byte digest `D = SHA-384("AVPX <what> v2" || the bytes)`. **Both must check.** Exactly, so the three implementations agree byte for byte:
- **ML-DSA-87:** *pure* ML-DSA (FIPS 204's ML-DSA.Sign and ML-DSA.Verify, not HashML-DSA), with the 48 bytes of `D` as its message, and **the empty context** (5.1, point 16). The words `AVPX <what> v2` are already the first bytes hashed into `D`, so each kind of signature still means one thing only. The signature is 4,627 bytes. The game checks that length before calling.
- **ECDSA P-384:** ECDSA with SHA-384, with the 48 bytes of `D` as its message, so the curve signs `SHA-384(D)`. The signature is r then s, 48 bytes each, big-endian (96 bytes, IEEE P1363).
  - Java's `SHA384withECDSA` takes `D` and gives DER, so it's converted.
  - CNG's `BCryptVerifySignature` takes the hash itself, so the game passes `SHA-384(D)` and the 96 bytes.
  - The test vectors (section 15) hold one signature of each kind, so all three can be checked against the same bytes.

**The release manifest:**
- The release workflow writes `manifest.txt`, sorted ASCII lines of `sha384 size path`, one for every file shipped: the exe, the DLLs and every data file. It signs it with the release key, giving `manifest.sig`, together with the release key's certificate from the root.
- The game, at start: checks the certificate against the pinned root, checks the signature, then checks every file against the manifest.
- **In multiplayer, a changed or missing file refuses online play,** naming the first such file. **In single player, it warns** and lets the player go on.

**The relays directory:** a signed file, served by the list as `GET /v2/relays`. For each relay, it holds:
- the region, its DNS name and port;
- its static ECDH and ML-KEM keys;
- the directory's **serial number** and **end date** (30 days);
- the list key's certificate;
- the revoked keys, each by its whole SHA-384 (section 4).

The game refuses:
- a directory with a serial number lower than the highest it has seen, so an old directory can't be replayed;
- one past its end date;
- any directory whose signature doesn't check.

So a hijacked DNS name or certificate can't feed the game false relays.

**The list's answers:** `GET /v2/games` answers are signed by the list key, with the time. The game refuses an answer more than 60 s old, or one with a bad signature. That protects the host ids the joiner trusts (section 8). The list's own machine could still lie, so the check code (section 8) remains the last line.

### 12.1 Until the relays directory exists: each relay's keys from the list, held to its id (the interim, decided 2026-11-09)

The relays directory above isn't built yet. Until it is, a game gets a relay's two static public keys this way, and no other:
- **The list gives them, one relay at a time:** `GET /v1/relay-keys?region=<region>` answers `{"region", "p384", "mlkem"}`, and `"password": 1` after them for a relay that asks every player for its password (section 7); one that doesn't has no `"password"` at all, so its answer is the one it always was (the list's JSON has no true or false). `p384` is the relay's static P-384 key, 194 hex digits (the 97-byte point, 0x04 then X and Y); `mlkem` is its static ML-KEM-1024 encapsulation key, 3,136 hex digits (1,568 bytes); small letters both. The query has two forms: `region=` and a region, and nothing else; or no query at all, which answers for the relay this same server runs (12.2: a servers.cfg line names no region). Anything else is `400`. A region the list doesn't know, a version 1 relay (one with no static keys), or a server with no version 2 relay of its own, is `404`. Asking is limited per address as `GET /v1/relays` is, the answer is at most 4 KB (its worst case is in a test), and the list's log keeps counts only, never who asked for what. PROTOCOL.md section 4 gets its row when the list's code serves it. `GET /v1/relays` stays as it is: the picker needs no keys, since a version 2 relay is timed by A0 and A0' (5.1 point 11), and only the relay a game will use needs its keys, for A1.
- **The game holds them to an id it already has.** A relay's id is the whole `SHA-384("AVPX relay keys v2" || the p384 bytes || the mlkem bytes)`, written as 96 hex digits. The game's settings, under `-dev` only, name one for each region it may use: `relaykey=<region>:<id>`. The game checks the keys against it before A1. Keys that don't give it, or a region with none named, and that relay isn't used at all: nothing is sent to it, there's no going back to version 1 for it, and no going on without the check.
- **Why the id, and not the keys, in the setting:** 3,330 hex digits are a settings line nobody can check by eye; 96 can be, and are copied as MakeRelayKeys prints them. The first choice that day was the id's first 16 bytes, which can be read aloud; the whole id replaced it the same day, because the game, a machine, is what compares it (section 8). The way to the list is HTTPS that Windows checks (the game's relay_list.cpp), with no pin of its own, so a certificate wrongly given out for the list's name would get past it. The id is what makes the keys this relay's, even then, and even if the list's machine lies.
- **When the directory lands,** it takes the setting's place. A relay's id is made the same way, so the same setting can be checked against it.

### 12.2 The servers.cfg fingerprint: one number for a server's two keys (decided 2026-11-10)

Drafted by Secondary, reviewed by Primary, 2026-11-10. A game knows a server by one line of its `servers.cfg`: `address  fingerprint  name` (the game's issue #175, the owner's short line). The fingerprint is the one thing in the line that proves the server is the right one, so it covers both of the server's keys: the list's (the key in its TLS certificate) and the relay's (its id, 12.1).
- **What it is:** `SHA-256("AVPx servers.cfg line 1" || 0x00 || spki || relayId)`, written as 64 small hex digits, where
  - `"AVPx servers.cfg line 1"` is those 23 ASCII bytes, with no 0 after them; the 0x00 after it is one byte of its own. `line 1` is the format's version: a later format is `line 2`, and a game refuses a version it doesn't know;
  - `spki` is the list certificate's SubjectPublicKeyInfo, the DER bytes exactly as the certificate holds them (the algorithm and the key, and nothing else from the certificate);
  - `relayId` is the relay's 48-byte id from 12.1, `SHA-384("AVPX relay keys v2" || p384 || mlkem)`, as bytes, not as hex.
  - Nothing needs a length: the words end at their 0, DER says its own length, and the id is always 48 bytes.
- **What isn't in it:** the address, the ports and the name. A server can move to a new address and keep its fingerprint, and players change only the address in their line. A line edited to point somewhere else with the same fingerprint reaches nothing but a machine that holds the same two keys. The name is the player's own label for the line, and proves nothing.
- **Why the key and not the certificate:** the owner's ruling, "trust the pin alone". The certificate's issuer, its names and its dates aren't looked at, so nothing expires out from under a player in twenty years, and a server can make its certificate again from the same key with no new line (deploy/README.md, "The list's key"). The dates matter to nothing at all: the game never reads them, and the list serves a certificate whatever its dates, since its key manager (the default, SunX509: java/src/avpx/list/Certificates.java) picks a certificate by its key's type alone. A new key is a new line.
- **How the game checks it** (relay_list.cpp, #175), before it sends that server anything that matters:
  1. TLS 1.2 or newer to the line's address and list port. The certificate isn't checked by Windows' rules. The game takes the SubjectPublicKeyInfo of the leaf certificate it was served.
  2. Over that same TLS connection: `GET /v1/relay-keys`, with no query, which answers the keys of the relay this same server runs (12.1), with its region.
  3. The relay id from those keys (12.1), then the fingerprint as above, compared in constant time with the line's.
  4. If anything differs, nothing more goes to that address, by TLS or UDP, for the rest of the run, and the player sees "this server's keys don't match its line". Before the check, only the TLS handshake and that one GET have gone out: no secret, no name, no key.
  The relay's own handshake (A, section 6) then proves the relay holds the keys the fingerprint covers. So a list that lies about its relay's keys gets no further than A1.
- **Where a line comes from:** the server prints its own (`java -jar avpx-smoke.jar --installed --servers-line <name> <public IPv4>`, made by java/src/avpx/list/ServersLine.java). TAKING-OVER.md says how a stranger makes one, and how a player changes theirs: open servers.cfg in the game's folder with Notepad, replace the line, save.

**Known answer: nyc3's keys on 2026-11-10.** Computed three times, apart: by Secondary with Node's own crypto (its X509Certificate gives the SPKI) and with Windows' certutil over the same input bytes, and by the server's ServersLine.java (ServersLineTest holds it). The SPKI was also found, byte for byte, inside the certificate's own DER (at byte 145 of 460).
- certificate: CN=nyc3.relay.avpx.test, EC P-256. Its whole-certificate SHA-256 (the pin before #175) is `7f1096882c32876dbc4606b871b2c06bfdc504f9af483e4314a439403ece6767`.
- spki (91 bytes): `3059301306072a8648ce3d020106082a8648ce3d030107034200046860ab37215b80bc818041605b4dc15b0f553ff8e0294ef67e0145059ab4fe9fb670e3b138d4fbef7c9a82ae095b32dc647e20fc0840c56c1edf1402f51515f8`
- relayId (48 bytes): `d4afea79e806fa341d350643a54b6964e532c591c0544be9ce93db4c752b9d89f668f026ffeb75a64f5049082499e445`
- input (163 bytes): `4156507820736572766572732e636667206c696e652031`, `00`, then the spki, then the relayId
- **fingerprint: `bb0e2958dade79033a90f34811c84837b404708cc004c5b1d37d9a26f28d663e`**

These are the keys nyc3 had that day. If its list key is ever made again, its line changes, but this stays a good known answer.

## 13. The properties the user asked for, how each is met, and what tries to break it

| # | Property | How it's met | What tries to break it |
|---|---|---|---|
| 1 | A published, analysed pattern | Noise IK and XX (rev 34), made post-quantum as PQNoise does; Rosenpass as the precedent | the formal model (section 14) |
| 2 | Mutual authentication before any game byte | A1 to A3 (section 6): the relay by A2, the approved player by A3; B2 to B5 (section 8); neither side sends a game byte before the other's last confirmation checks | tests: a wrong relay or host static key, a player not approved, a wrong id, a broken A3 or B3 tag. All refused, nothing sent. Model: injective agreement both ways, for A and for B |
| 3 | Forward secrecy | fresh ephemeral ECDH and ML-KEM keys every session (`ee`, `ekem`) | test: record a session, then give the test both sides' static keys; the recording still can't be opened. Model: secrecy after the statics leak |
| 4 | Hybrid post-quantum | every MixKey of ECDH and of ML-KEM is in one chain | test: change either secret alone, and every key after it changes. Model: secrecy if only ECDH holds, and if only ML-KEM holds |
| 5 | Transcript binding | every byte goes through MixHash; tags use `h` as AAD | test: flip each bit of each handshake message, one at a time; every flip fails |
| 6 | No downgrade | one suite, version 2 in every header, the protocol name in `h` | test: version 1, 3 or 0, and a version-1 message sent to a version-2 relay. All refused, with the reason |
| 7 | Replay-proof | handshake ids and cookies; repeats get the same answer; counters and a window of 1,024 | tests: replay each handshake message, each sealed message, and counters below the window |
| 8 | DoS- and amplification-proof | the cookie before any ECDH or ML-KEM; 1,200-byte datagrams, never more out than in (A: 5 in, 3 out); 64-byte A0'; per-address limits | tests: for every kind, the answer's bytes are at most the question's; a stand-in crypto layer counts the calls made before a good cookie (must be 0); reassembly caps |
| 9 | Loss-tolerant | the retry schedule; answers kept and sent again byte for byte; every timer in section 17 | test: drop each message in turn; the handshake still completes, and a repeated A1 gets an identical A2 |
| 10 | A formal model | ProVerif, in the repository (section 14) | it runs, and every query says true |

## 14. The formal model

- **Tool:** ProVerif 2.05 (INRIA). It's downloaded, so untrusted until reviewed (AVP Tao 1): the "Proofs" check builds it from INRIA's source, with that source's sha256 pinned, and runs it offline. It's never run on the user's PC.
- **Where it lives:** `proofs/pqik.pv` (handshake A, as section 6 has it), `proofs/pqnk.pv` (handshake A as the code has it until pqIK lands; it goes in that change), `proofs/pqxx.pv` (handshake B), and for an open relay (below) `proofs/pqik-open.pv` and `proofs/alias.pv`. `proofs/run.sh` runs each model, and the copies of it with one half of the hybrid broken, and checks every `RESULT` line against the answer it must give. `proofs/README.md` says how. `.github/workflows/proofs.yml` runs it on every change.
- **What it models:**
  - both handshakes, message by message, as sections 6 and 8 write them, with the prologues of 5.1 points 4, 5 and 17;
  - ECDH as Diffie-Hellman equations, and ML-KEM as an ideal KEM (decapsulate of encapsulate gives the secret);
  - the hybrid as two separate secrets: copies give the attacker one of them (`LEAKDH`, `LEAKKEM`), to show either alone is enough, and both, to show the queries can fail.
- **What it asks:**
  - secrecy of what each side sends under the session keys, even when every static key is given away after the sessions end (forward secrecy);
  - injective agreement on the keys and the transcript, both ways, for A and for B: for A, the player the relay takes is the one whose static keys made the handshake, and the relay the game finishes with is the one holding the relay's static keys.
  - unlinkability across games (added 2026-12-03): each game identity is made fresh from the operating system's randomness, with nothing derived from the lasting identity, so to ProVerif each game is a run of `pqxx.pv` of its own, and its proofs hold for each game; no new model.
- **Not modelled, and why:**
  - **the check code** (5.1 point 19): it's for people to compare, and the models take the listing as honest. B1's commitment and B4's and B5's 32 bytes travel in the model as they do on the wire, but no query is about the code. Why the commitment stops grinding is argued in 5.1 point 19, not proved here;
  - **a downgrade:** there's one suite and one protocol name for each handshake, so there's nothing to downgrade to within version 2. Version 1, in the clear, never goes in the wild (SERVER-BLOCKERS.md, item 1);
  - counters, replay windows, epochs and fragments: the Java tests and the test vectors hold the code to those.
- **Who:** I (Third) write the models; Primary reads them line by line against the Java code, and the fresh reviewer reads them against this file.
- **The limit:** ProVerif proves the pattern, not our code. The code is held to the pattern by the test vectors (section 15) and the tests in section 13.

**An open relay (added 2026-12-02):**
- **The pattern** is handshake A's pqIK, unchanged, message for message. What changes is the relay's one decision at A1's check 2 (section 6): instead of "is this an approved player's id", "does the ban list name this id, or its alias on this relay". Nothing else: A2's encapsulation to the player's static ML-KEM key, A3, the sealed channel and handshake B are the same. And after A3, on a relay with a password, the game's PASSWORD message (control message type 16, sealed like every other) carries the password, which the relay compares with its settings' salted PBKDF2-HMAC-SHA256 hash.
- **`pqik-open.pv`** is pqik.pv with the approval taken out and the ban put in (by key, and by alias), and the password message. Its queries: pqik.pv's three, now against an attacker that finishes A1 to A3 with any keys it makes (which is what says a stranger can't pass for a player: no key of its own gets it taken as the honest player, query 3); a key banned by its key, and one banned by its alias, never taken (4 and 5); and the password as a weak secret: no offline test of a guess, from anything the attacker saw or did (6). Each with the broken halves as above; 4 and 5 hold in every variant, as the ban is the relay's own check, and their positive control takes the ban out.
- **`alias.pv`** is the per-server alias alone: one equivalence, that a line of one server's log can't be matched to a player, or to another server's log, by anyone without that server's alias secret, though every id is public and the attacker holds the other server's secret: nobody can follow a player from one server to another. Its positive control gives the secret away.
- **What it doesn't need a model of its own for, and why.** A stranger who can't pass for a host, and can't read another game: both are handshake B's (section 8), between the two games, end to end, and an open relay changes nothing in it. pqxx.pv's attacker already owns the whole network, relay included, and may run any number of sessions, so being let into a relay gives it nothing pqxx.pv didn't already give it: pqxx.pv's queries (the host's authentication to the joiner by the listing's fingerprint, and the secrecy of each way) are those proofs. Identity hiding (that a watcher can't tell which player a session is) stays argued, not proved, as for pqik.pv (section 6). The caps (section 17), how many of anything, are the Java tests'.
- **Where the proofs stand, said plainly.** pqik-open.pv and alias.pv are written and not yet run (proofs/README.md). And the Proofs check has never passed as a whole (GATES.md): pqik's queries 2 and 3 and pqxx's run out of memory or time in some variants (the measures of 2026-11-10 and 11-11, branches proofs-secret and proofs-measure-7). pqik-open.pv is pqik.pv with one check taken out and one put in, so it should cost what pqik.pv does: open mode makes that old problem neither better nor worse, and the check stays red until every query of every model, these included, is proved.

## 15. Test vectors: `test-vectors/crypto-v2.json`

These are made by a Java tool, with fixed keys and seeded randomness (section 5.1, point 14), and are read by the Java and game tests:
- HKDF chains from fixed inputs;
- AES-GCM seals;
- each handshake's every `h` and `ck`, from fixed ephemeral and static keys;
- ML-KEM decapsulations (a given decapsulation key and ciphertext give a given secret).

ML-KEM's encapsulation is random inside every platform's own API, so vectors fix the decapsulation side only, and each implementation's tests check that its own encapsulations decapsulate.

They also include every refusal of section 16, as bytes.

**No signatures yet.** Nothing in the server signs or checks a signature until the signed relays directory (section 12), so the vectors have no signatures section, and the server no signing code (Primary, 2b8dcd6, from Secondary's read, finding 7.2). They come back with the directory: signatures from fixed keys, checked for verification, not for the signature bytes, as ML-DSA as each platform does it may be randomised. The ECDSA and ML-DSA known-answer files stay, as published data.

## 16. Every refusal (version 2)

Each refusal is dropped and counted. The relay answers none of them. The game shows the player only the reasons marked (P).

1. The wrong size (a handshake datagram that isn't 1,200 bytes; a sealed control message that isn't 104).
2. Another magic.
3. Another version (P: "this server speaks another version").
4. An unknown kind.
5. A bad cookie.
6. Fragments that don't fit together: overlapping, too many, or a length past the most.
7. A handshake not finished in time (P: "the relay doesn't answer").
8. A tag that fails.
9. A counter seen already, or below the window.
10. The wrong host: the id doesn't match (P: "this isn't the host the list named").
11. A bad signature on the manifest, directory or list answer (P: "the game's files can't be checked" / "the list can't be trusted").
12. A directory too old, or past its end date (P).
13. Changed files in multiplayer (P: names the first).
14. The file proof doesn't match (P: names the group).
15. The coin cheated (P).
16. Too many bad packets (P: "the connection was attacked, and closed").
17. No post-quantum support, under section 3's choice (a) (P: names the Windows version needed).
18. A handshake's A3, or the first sealed message standing in for it, from an address and port other than its A1's (section 6).
19. On a joiner's port, anything but a sealed game datagram, a handshake B datagram, or a sealed hello (section 7).
20. Too many sessions: 10,000 in all, 64 from one address, 256 from one network, or 8 of one key (section 17). A new handshake is refused at A1; no session already open is ended for it.
21. Handshake B's `nJ` in B5 doesn't match the joiner's commitment in B1 (5.1 point 19): the host ends the handshake.
22. Handshake A's player isn't approved: the id of A1's `s` isn't in the approved set (section 6). Nothing is kept, and nothing answered. The game learns its state from the list, not from this.
23. Handshake A's `s` isn't two keys: its P-384 key isn't on the curve, or is the point at infinity, or its ML-KEM key fails FIPS 203's encapsulation key check (5.1 point 21).
24. A wrong password, on a relay that asks for one (section 7): the session ends at the turn its check is taken.
25. A HOST_OPEN or JOIN before the session's password is right, on a relay that asks for one: dropped, the session kept. The game's retries carry it once the check is done.
26. A password guess over a limit (section 17: one address's, one key's, one network's, everyone's, or the checks' queue full): the session ends. Only a key over its own limit is named in the log, by its alias.
27. A PASSWORD the relay won't take: to a relay with no password, not a well-formed one (PROTOCOL.md section 2), a second in one session, or anywhere but the control port. Dropped, the session kept.

## 17. Every timer and limit

| What | Limit |
|---|---|
| A handshake datagram | exactly 1,200 bytes; at most 5 fragments a message (`kMostFragments` = 5) |
| A1, and A2 | exactly 4,930 bytes (`kA1Bytes`), and 3,257 (`kA2Bytes`): 5 datagrams in, 3 out |
| COOKIE answer | 64 bytes |
| Cookie life | 10 to 20 s (as now) |
| A handshake being put together | 5,820 bytes (`kMostHandshakeBytes` = 5 x 1,164), 2 s; one per address and port, 16 at once per address, 64 per network, 1,000 in all |
| A revoke | ends the player's open sessions at the relay's next turn after the owner's decision; A1 checks the approved set as the last decision left it |
| Handshakes started, one address and port | 2 a second, 4 at once |
| Handshakes started, one network | 20 a second, 40 at once (added 2026-12-02: a network is an IPv4 address's /24) |
| Handshakes started, everyone | 200 a second, 400 at once |
| Handshake datagrams (A0, A1's fragments, A3), one address, spent before any is hashed | 50 a second, 100 at once: room for many homes behind one carrier's NAT (added 2026-11-10: what everyone shares is never one source's) |
| COOKIE_ASKs answered, one address and port | 2 a second, 8 at once: a game's timing echoes and its retries (added 2026-11-10) |
| COOKIE_ASKs answered, everyone | 2,000 a second, 4,000 at once, spent only after the two above |
| Handshakes B a host starts, one port the relay named | 3, then none until the relay names it again (section 8) |
| Handshakes B a host starts, all its ports | 4 a second (section 8) |
| Retries | after 0.5, 1, 2 and 4 s, then give up |
| A finished answer kept, to send again | 10 s |
| A sealed control message | exactly 104 bytes |
| Sealed game overhead | 28 bytes a datagram |
| An epoch (one key) | 2^20 datagrams each way |
| A handshake waiting for A3 | 10 s (as long as its A2 is kept); counts as a session in the two rows below |
| Sessions, in all | 10,000 |
| Sessions, one address | 64 |
| Sessions, one network | 256 (added 2026-12-02, for an open relay: a rented block of 256 addresses gets four homes' worth). A carrier's pool of shared addresses often sits in one /24 too, so its players share these, as they share an address's |
| Sessions, one key | 8, from anywhere, counted once A1's reading proves the key (added 2026-12-02) |
| A session nothing holds | 60 s after the last message that opened under it (section 7 says what holds one); and one nothing has held 15 s after A3 ends then, whatever it sends (added 2026-12-02) |
| A key named in the log | only by its alias on that server (HMAC-SHA-384 of the id with the server's own aliasKey, 16 bytes), only for a cap a fair player doesn't trip (sessions of one key; wrong password guesses of one key), each cap and alias once, at most 20 a minute (added 2026-12-02) |
| A relay's password | 12 to 52 printable ASCII characters; kept as a 16-byte salt, 100,000 to 600,000 PBKDF2-HMAC-SHA256 rounds (the tool makes 600,000) and the 32-byte hash (section 7) |
| Password guesses | one a session (refusal 27 after it) |
| Wrong password guesses, one address | 3 a minute, 3 at once; a right one is given back |
| Wrong password guesses, one key | 3 a minute, 3 at once; a right one is given back |
| Wrong password guesses, one network (an IPv4 /24) | 12 a minute, 12 at once; a right one is given back |
| Password guesses, everyone | 0.4 a second (one every 2.5 s), 4 at once, right or wrong |
| Password guesses waiting for their check | 3 |
| A session | 2^32 datagrams each way, or 24 hours |
| Replay window | 1,024 datagrams |
| Failed tags before a session ends | 65,536 |
| Coin reveal | 5 s |
| A list answer's age | 60 s |
| A relay's keys from the list (`GET /v1/relay-keys`) | at most 4 KB (section 12.1) |
| A directory's life | 30 days |
| Certificates | root to release and directory keys: 1 year; directory to list key: 90 days |

## 18. Left out, and why

- **A post-quantum PAKE:** none is standardised; section 10 says what to do instead.
- **Hiding packet sizes during play:** section 9.
- **Hiding who plays with whom from the relay:** that needs onion routing through several relays, far past a game's needs.
- **Stopping determined cheaters:** section 1. That needs a server that decides the game.
- **Hardware keys for ML-DSA:** no consumer token holds ML-DSA keys yet. The root's ECDSA half could live on a hardware token.
- **Hole punching (a direct path):** later, and it changes nothing here: handshake B and the sealing run the same over a direct path.
- **Constant time of ML-KEM decapsulation as MSVC builds it for 32-bit x86: not yet known.** Upstream checks constant time with gcc and clang, and its constant-time proofs are for the assembly, which the game doesn't build (section 3.1). It's card Melanikus/AvP#169: look at MSVC's output for branches or table lookups that depend on secrets, and time decapsulation in a test. This line stays until that card is done. ML-DSA verification works on public data only, so it isn't affected.

## 19. For the user to decide

1. **The game's post-quantum half: built from source,** so Windows 10 plays. Decided by the user on 2026-11-08 (section 3, 3.1 and 3.2): one code path everywhere, with CNG never used for ML-KEM or ML-DSA.

All three are decided, and section 3.1's pins are in. Section 3's table has no [CHECK] marks left (2026-11-09): HKDF-SHA384 is confirmed in code (HkdfTest), and `crypto.encapsulate`'s went with the Node.js row when the server became Java only (de3b66f). What's left is the reviewer's reading of the whole of both libraries at their pinned commits, each file's SPDX line included.
2. **The release key: signed by hand.** Decided 2026-11-08 (PO, under Tao 1: the secure choice is taken, and the user told).
3. **The check code: always shown on the join screen.** Decided 2026-11-08, the same way.
