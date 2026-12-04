package avpx.v2;

import avpx.crypto.Hkdf;
import avpx.relay.AddressHasher;
import avpx.relay.Networks;
import avpx.relay.PerSender;
import avpx.relay.Protocol;
import avpx.relay.RandomBytes;
import avpx.relay.Relay;
import avpx.relay.RelayCore;
import avpx.relay.RelayCore.Out;
import avpx.relay.TokenBucket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

// A version 2 relay (CRYPTO.md sections 5 to 7, 16 and 17): handshake A, then every control message sealed, in front of the same
// RelayCore that keeps the games. Written 2026-11-09 by Melanikus for AVPx Dedicated Server.
// Modified 2026-11-10 by Melanikus for AVPx Dedicated Server:
//   each source has its own share of the handshake's first steps, spent before anything is hashed (ONE SOURCE'S SHARE, below)
// Modified 2026-12-02 by Melanikus for AVPx Dedicated Server:
//   an open relay's caps: per network, per key, and a session that holds no game (THE CAPS AN OPEN RELAY NEEDS, below)
//
// WHAT COMES TO IT, AND WHAT IT DOES. A refusal is counted, by its number in CRYPTO.md section 16, and never answered.
//
//   On the control port, a 1,200-byte handshake datagram (Fragments.java):
//   - A0, COOKIE_ASK (kind 1): answered with A0', COOKIE (kind 2), 64 bytes holding the handshake's id and its cookie. Nothing is kept.
//     At most 2 a second from one address and port (8 at once), then 2,000 a second from everyone.
//   - A1 (kind 3), in 5 fragments. Each fragment's cookie is checked first, with nothing kept to check it (refusal 5). Then the
//     fragments are put together: one handshake at a time from each address and port, at most 16 from one address and 1,000 in all,
//     each for at most 2 s. When A1 is whole, HandshakeA reads it: the player's static keys in it must be keys (refusal 23) and an
//     approved player's (refusal 22), and its tags must hold (refusal 8). Then the relay answers with A2, in 3 datagrams. A2 is kept
//     10 s: the same A1 again gets the same A2, byte for byte, never a new one, which would make a second set of keys (section 6,
//     "Losses").
//   - A3 (kind 5): its cookie checked the same way; then it must be exactly the 16 bytes the game's keys make (HandshakeA.expect), from
//     A1's own address and port (refusal 18). Then the session is the game's, and the player A1 named is proved: only they could open
//     A2's encapsulation to their static ML-KEM key and so make A3.
//   On the control port, a 104-byte sealed control message (Channel.java): opened under its session, and the 64-byte message in it
//   handed to RelayCore, whose answers are each sealed under the session they're for. If A3 was lost, the game's first sealed message
//   that opens under the handshake's keys confirms them instead.
//   On a joiner's port: a 104-byte sealed hello, opened under its sender's session and handed to RelayCore the same way; or, passed on
//   unread, the games' own: handshake B's datagrams (AVPE, exactly 1,200 bytes, section 8) and their sealed packets (AVPG, 28 to 1,500
//   bytes, section 9). Nothing else goes through (refusal 19): no plaintext, ever.
//   Anything else: the wrong size (1; every version 1 message is one), another magic (2), another version (3), an unknown kind (4).
//
// WHO MAY PLAY (CRYPTO.md section 6, server #24): whether a player's id may play here is asked of the approvals (Approvals.java) at each
// A1. A relay that approves players asks its owner's last decisions (the access store); an open relay (added 2026-12-02) says yes to any
// key its ban list doesn't name (OpenApprovals.java). Once a turn (tick), the approvals say whose approval was
// taken back, or who was banned: that player can start no new handshake, and every session of theirs ends at once, with the games they
// host and the joiner's ports they hold (revoke).
//
// THE CAPS AN OPEN RELAY NEEDS (added 2026-12-02). Approval was the wall: a stranger never got as far as A2's work. On an open relay every
// A1 with a good cookie buys a full A2 (three ECDHs and two ML-KEMs), and a key costs nothing to make, so what one stranger may hold is
// capped by what they can't make up so easily, their network, as well as by their address and their key:
//   - per network (Networks.java: an IPv4 address's /24): A1s being put together (64), handshakes started (20 a second, 40 at once) and
//     sessions (256), so a rented block of 256 addresses gets no more than four homes' worth;
//   - per key: sessions (8), counted from anywhere, once A1's reading has proved whose key it is;
//   - a session that holds no game and no joiner's port 15 s after A3 ends: a session is for playing, and the game hosts or joins at once.
// Each cap that holds is counted in the line of counts by its name (tripped), and that's the one place that says WHO tripped one: only
// as the key's alias on this server (Alias.java), never the key, and nothing for a fair player. So a line names an alias only for a cap
// a fair player doesn't trip (sessions of one key: no fair game holds 8), never for one they can (a session that held no game: a join to
// a game that has just ended), never for a cap met before A1's reading proves the key (per network), and only where the approvals have
// aliases (an open relay's). At most 20 are named a minute, each cap and alias once, and the rest are counted; the operator bans an
// alias by writing it in the ban list.
//
// WHY THIS ORDER: the cheap checks first, and nothing kept before the cookie shows the sender gets packets at its address. The
// expensive work (ECDH and ML-KEM) starts only when the whole of A1 is in, and only within the limits on handshakes started (2 a second
// for one address and port, 200 a second for everyone). The relay never sends more datagrams than it was sent: one smaller for A0, and
// 3 for A1's 5.
//
// ONE SOURCE'S SHARE (added 2026-11-10). What everyone shares must never be one source's to use up, and no source may make the relay
// hash past its own share. So, before anything is hashed, every handshake datagram (A0, A1's fragments, A3) is spent from its address's
// own share: 50 a second and 100 at once, room for many homes behind one carrier's NAT. An A0 then spends its address and port's share,
// 2 a second and 8 at once (a game's timing echoes and its retries), and only then everyone's, 2,000 a second. A source past its share is
// dropped there, and has spent nothing that others need. On UDP an address can be made up, so these are shares, not proofs: the cookie
// is the proof, and the everyone limits still hold whatever a crowd of addresses sends.
//
// HOW LONG A SESSION LASTS: while a game or a joiner's port holds it (its host's, or the two ends of a joiner's port, whose hellos may
// come again from a new address), or for 60 s (sessionIdleMilliseconds) after the last message that opened; and never past 24 hours or
// its other limits (Channel.java). A session nothing has held 15 s after A3 ends then (gameWithinMilliseconds). At most 10,000 sessions
// in all, 64 for one address, 256 for one network and 8 for one key, handshakes waiting for A3 among them; more is refused at A1
// (refusal 20), and no session is ended to make room (CRYPTO.md section 17).
//
// It isn't safe to use from two threads at once, and doesn't need to be: the relay runs on one thread (RelaySockets.java).
public final class SealedRelay implements Relay {
  // Every limit, with its starting value (CRYPTO.md section 17). A test changes some, on a Limits of its own.
  public static final class Limits {
    public long cookieSlotMilliseconds = 10000;       // a cookie is good for 10 to 20 s
    public long assemblyMilliseconds = 2000;          // for A1's fragments all to come
    public int mostAssembliesPerAddress = 16;
    public int mostAssemblies = 1000;
    public double startRate = 2;                      // handshakes started, from one address and port
    public double startBurst = 4;
    public double everyoneStartRate = 200;            // and from everyone
    public double everyoneStartBurst = 400;
    public double handshakeRate = 50;                 // handshake datagrams (A0, A1's fragments, A3) from one address, before any is
    public double handshakeBurst = 100;               //   hashed: room for many homes behind one carrier's NAT (5.1, point 12)
    public double senderAskRate = 2;                  // COOKIE_ASKs answered, from one address and port: a game's echoes and retries
    public double senderAskBurst = 8;
    public double askRate = 2000;                     // COOKIE_ASKs answered, from everyone
    public double askBurst = 4000;
    public long answerMilliseconds = 10000;           // A2 kept to send again; the keys kept waiting for A3
    public long sessionIdleMilliseconds = 60000;      // a session nothing holds, with no message that opened for this long, ends
    public int mostSessions = 10000;                  // sessions, and handshakes waiting for A3, in all
    public int mostSessionsPerAddress = 64;           // behind a carrier's NAT many homes share one address (5.1, point 12)
    public int mostSenders = 10000;                   // address-and-ports the limits on handshakes started remember
    public double guessRate = 3.0 / 60;               // WRONG password guesses from one address: 3 a minute (a right one is given
                                                      //   back, so friends behind one router all come in)
    public double guessBurst = 3;
    public double keyGuessRate = 3.0 / 60;            // and from one player's key, wherever it is
    public double keyGuessBurst = 3;
    public double networkGuessRate = 12.0 / 60;       // and from one network (an IPv4 /24, Networks.java): four addresses' worth, so
    public double networkGuessBurst = 12;             //   one rented block can't spend everyone's below and keep friends out
    public double everyoneGuessRate = 0.4;            // and from everyone: a check takes about 1.1 s of the smallest relay's one core,
                                                      //   so 0.4 a second keeps the checks under half of it, the rest for the games;
                                                      //   PasswordChecks' queue of 3 caps only how many wait (PasswordChecksTest)
    public double everyoneGuessBurst = 4;
    // An open relay's caps (2026-12-02, THE CAPS AN OPEN RELAY NEEDS, above). A network is an IPv4 address's /24 (Networks.java).
    public int mostAssembliesPerNetwork = 64;         // A1s being put together from one network: four addresses' worth
    public double networkStartRate = 20;              // handshakes started from one network: ten address-and-ports' worth
    public double networkStartBurst = 40;
    public int mostSessionsPerNetwork = 256;          // sessions, and handshakes waiting for A3, from one network: four addresses' worth
    public int mostSessionsPerKey = 8;                // sessions, and handshakes waiting for A3, of one player's key, from anywhere
    public long gameWithinMilliseconds = 15000;       // a session that holds no game and no joiner's port this long after A3 ends
  }

  // The caps an open relay needs, as the line of counts names each one that held; namesWho, whether a key that trips it is named by its
  // alias (THE CAPS AN OPEN RELAY NEEDS, above)
  enum Cap {
    ASSEMBLIES_PER_NETWORK("A1s being put together from one network", false),
    STARTS_PER_NETWORK("handshakes started from one network", false),
    SESSIONS_PER_NETWORK("sessions from one network", false),
    SESSIONS_PER_KEY("sessions of one key", true),
    // A relay that asks for a password (usePassword): a guess over one of its limits, refusal 26. Only a key over its own limit is named:
    // its own wrong guesses did that (a right one is given back). An address's limit, everyone's and the checks' queue can be met by a
    // fair friend (a roommate's typos, a flood of strangers), so they name nobody
    GUESSES_PER_ADDRESS("password guesses from one address", false),
    GUESSES_PER_KEY("wrong password guesses of one key", true),
    GUESSES_PER_NETWORK("wrong password guesses from one network", false),
    GUESSES_FROM_EVERYONE("password guesses from everyone, or with the checks' queue full", false),
    NO_GAME("sessions that held no game in time", false);

    final String words;
    final boolean namesWho;

    Cap(String words, boolean namesWho) {
      this.words = words;
      this.namesWho = namesWho;
    }
  }

  // Aliases named in the log at most this many times a minute, each cap and alias once (tripped)
  static final int MOST_NAMED_A_MINUTE = 20;

  // The kinds of handshake datagram (CRYPTO.md section 6's table)
  static final int COOKIE_ASK = 1;
  static final int COOKIE = 2;
  static final int A1 = 3;
  static final int A2 = 4;
  static final int A3 = 5;

  static final int COOKIE_ANSWER_BYTES = 64;
  private static final int MOST_BAD_A3 = 4;
  private static final byte[] TO_RELAY = Fragments.toRelay();
  private static final byte[] END_TO_END = Fragments.hostToJoiner();
  private static final byte[] GAME_MAGIC = "AVPG".getBytes(StandardCharsets.US_ASCII);
  private static final int GAME_OVERHEAD = 28;
  private static final long COOKIE_KEY_LIFE_MILLISECONDS = 24L * 60 * 60 * 1000;
  private static final int COOKIE_KEY_BYTES = 32;
  private static final int REFUSALS = 27;

  // A1 being put together, from one address and port
  private record Assembling(byte[] id, String address, Fragments.Assembly assembly, long startedAt) {
  }

  // A handshake A2 was sent for: its A2 datagrams, to send again, and the keys, waiting for A3 or the game's first sealed message
  private static final class Answered {
    final byte[] id;
    final String address;
    final int port;
    final byte[] a1Hash;
    final List<byte[]> a2;
    final long madeAt;
    final String sessionKey;
    final String player;                          // the player's id (96 hex digits) A1 named, proved only once the keys are taken
    HandshakeA.Responder.Expected expected;      // null once the keys are taken, or given up on
    int badA3;

    Answered(byte[] id, String address, int port, byte[] a1Hash, List<byte[]> a2, long madeAt, String player,
        HandshakeA.Responder.Expected expected) {
      this.id = id;
      this.address = address;
      this.port = port;
      this.a1Hash = a1Hash;
      this.a2 = a2;
      this.madeAt = madeAt;
      this.player = player;
      this.expected = expected;
      this.sessionKey = hex(expected.keys().sessionId());
    }
  }

  // A session: its sealed channel, where its sender last spoke from on the control port, and when a message of it last opened. RelayCore
  // carries it as it is, unopened, on the ends and answers that belong to it.
  static final class Session {
    final Channel channel;
    final String key;
    final String player;                          // the approved player's id, proved by A3: what a revoke ends
    final String firstAddress;
    final long madeAt;
    String address;
    int port;
    long heardAt;
    int password = PASSWORD_NOT_GIVEN;           // where its password stands, on a relay that asks for one (below)
    String guessedFrom;                           // the address its guess was counted against, to give back if it was right
    boolean heldAGame;                            // whether a game or a joiner's port has held it yet (tick)

    Session(Channel channel, String key, String player, String address, int port, long now) {
      this.channel = channel;
      this.key = key;
      this.player = player;
      this.firstAddress = address;
      this.madeAt = now;
      this.address = address;
      this.port = port;
      this.heardAt = now;
    }
  }

  // What happened since the last line of counts
  static final class Counts {
    long asked;
    long started;
    long again;
    long finished;
    long ended;
    long opened;
    long overLimit;
    long noSession;
    long dropped;
    long unsealed;
    long revoked;
    long passwordsRight;
    final long[] refused = new long[REFUSALS + 1];
    final long[] tripped = new long[Cap.values().length];
  }

  private final RelayCore core;
  private final HandshakeA.RelayKeys keys;
  private final Approvals approvals;
  private final String region;
  private final SecureRandom random;
  private final RandomBytes bytes;
  private final Limits limits;
  private final Set<Integer> joinerPorts;
  private final PerSender starts;
  private final TokenBucket everyoneStarts;
  private final TokenBucket asks;
  private final PerSender handshakesFromAnAddress;   // ONE SOURCE'S SHARE, above
  private final PerSender asksFromASender;
  // A relay that asks for a password (usePassword): its checks, and the limits on guessing, made only then. Null on any other relay
  private PasswordChecks checks;
  private PerSender guessesFromAnAddress;
  private PerSender guessesFromAKey;
  private PerSender guessesFromANetwork;
  private TokenBucket everyoneGuesses;
  private final PerSender startsFromANetwork;
  private byte[] cookieKey;
  private long cookieKeyMadeAt;

  private final Map<String, Assembling> assembling = new HashMap<>();          // by address and port
  private final Map<String, Integer> assemblingPerAddress = new HashMap<>();
  private final Map<String, Integer> assemblingPerNetwork = new HashMap<>();
  private final Map<String, Answered> answered = new LinkedHashMap<>();        // by handshake id
  private final Map<String, Answered> waiting = new HashMap<>();               // by session id, until the keys are taken
  final Map<String, Session> sessions = new LinkedHashMap<>();                 // by session id
  private final Map<String, Integer> heldPerAddress = new HashMap<>();             // sessions, and handshakes waiting for A3
  private final Map<String, Integer> heldPerNetwork = new HashMap<>();             // the same, by network (Networks.java)
  private final Map<String, Integer> heldPerKey = new HashMap<>();                 // the same, by player's id
  Counts counts = new Counts();
  private final List<String> namedLines = new ArrayList<>();                   // aliases named since the last turn, to write then
  private final Set<String> named = new HashSet<>();                           // each cap and alias named since the last line of counts
  private long notNamed;                                                       // and those past MOST_NAMED_A_MINUTE

  // controlPort, ports, region, passKey and coreLimits are RelayCore's (its games). keys: this relay's static keys, whose public halves
  // the list gives games (GET /v1/relay-keys). approvals: which players are approved now, and whose approval was taken back (the access
  // store, AccessStore.java). bytes: random bytes for the cookie's key and the address hashes (RandomBytes.secure() for the server). random: for
  // each handshake's keys and session id (a new SecureRandom for the server). now: the time, in milliseconds since 1970.
  public SealedRelay(int controlPort, int[] ports, String region, byte[] passKey, HandshakeA.RelayKeys keys, Approvals approvals,
      RandomBytes bytes, SecureRandom random, RelayCore.Limits coreLimits, Limits limits, long now) {
    this.core = RelayCore.sealed(controlPort, ports, region, passKey, bytes, coreLimits, now);
    this.keys = keys;
    this.approvals = approvals;
    this.region = region;
    this.random = random;
    this.bytes = bytes;
    this.limits = limits;
    this.joinerPorts = new HashSet<>(core.relayPorts());
    this.starts = new PerSender(limits.startRate, limits.startBurst, limits.mostSenders, new AddressHasher(bytes));
    this.everyoneStarts = new TokenBucket(limits.everyoneStartRate, limits.everyoneStartBurst);
    this.asks = new TokenBucket(limits.askRate, limits.askBurst);
    this.cookieKey = bytes.next(COOKIE_KEY_BYTES);
    this.cookieKeyMadeAt = now;
    // Made after the cookie's key, so that the key is drawn from bytes as it always was. The relay's way (PerSender): where an address
    // can be made up, a crowd of made-up ones pushes out the longest quiet, never locks a real one out.
    this.handshakesFromAnAddress = new PerSender(limits.handshakeRate, limits.handshakeBurst, limits.mostSenders, new AddressHasher(bytes));
    this.asksFromASender = new PerSender(limits.senderAskRate, limits.senderAskBurst, limits.mostSenders, new AddressHasher(bytes));
    // Made last, for the same reason (2026-12-02)
    this.startsFromANetwork = new PerSender(limits.networkStartRate, limits.networkStartBurst, limits.mostSenders,
        new AddressHasher(bytes));
  }

  @Override
  public int controlPort() {
    return core.controlPort();
  }

  @Override
  public List<Integer> relayPorts() {
    return core.relayPorts();
  }

  @Override
  public int mostDatagramBytes() {
    return core.mostDatagramBytes();
  }

  private static String hex(byte[] b) {
    return HexFormat.of().formatHex(b);
  }

  private static boolean startsWith(byte[] d, byte[] magic) {
    return d.length >= magic.length && MessageDigest.isEqual(Arrays.copyOf(d, magic.length), magic);
  }

  private List<Out> refused(int number) {
    counts.refused[number]++;
    return List.of();
  }

  // A RELAY'S PASSWORD (a server for friends only; CRYPTO.md section 7). Main hands the relay its checks when
  // its settings hold a password (Settings.password), and nothing otherwise, and then a relay is as it always was. On a relay that asks:
  // - a session's PASSWORD message (type 16) is the relay's own, never the core's: one guess a session, handed to the checks' thread
  //   (PasswordChecks), after four limits: from one address, from one player's key, from one network, and from everyone (Limits; past one,
  //   refusal 26 and the session ends, so it can't go on guessing; a new one costs a whole handshake A);
  // - its verdict is taken at a turn (tick): right, and the session may host and join; wrong, and the session ends (refusal 24). A right
  //   one gives its guess back to its address's limit, its key's and its network's: those are for guessing, so only wrong guesses
  //   spend them, and friends behind one router all come in. Everyone's limit and the queue keep it: they cap the checks' work;
  // - until then, its HOST_OPEN and JOIN are dropped (refusal 25), and the game's own retries carry them once the check is done;
  // - nothing of this is ever answered, as no refusal is: a wrong password looks like any other refusal, and every guess costs the same work.
  // The limits are made here, not when the relay is: each draws its own hashing key from bytes, and a relay without a password draws none,
  // so its cookies and hashes are the very ones they always were.
  public void usePassword(PasswordChecks checks) {
    this.checks = checks;

    if (checks != null && guessesFromAnAddress == null) {
      guessesFromAnAddress = new PerSender(limits.guessRate, limits.guessBurst, limits.mostSenders, new AddressHasher(bytes));
      guessesFromAKey = new PerSender(limits.keyGuessRate, limits.keyGuessBurst, limits.mostSenders, new AddressHasher(bytes));
      guessesFromANetwork = new PerSender(limits.networkGuessRate, limits.networkGuessBurst, limits.mostSenders,
          new AddressHasher(bytes));
      everyoneGuesses = new TokenBucket(limits.everyoneGuessRate, limits.everyoneGuessBurst);
    }
  }

  // Whether this relay asks every session for its password (usePassword) before it may host or join
  public boolean asksForPassword() {
    return checks != null;
  }

  // Where a session's password stands (Session.password)
  static final int PASSWORD_NOT_GIVEN = 0;
  static final int PASSWORD_BEING_CHECKED = 1;
  static final int PASSWORD_RIGHT = 2;

  // A session's PASSWORD message: taken (no answer), or refused, by its number
  private List<Out> guessed(int localPort, Session s, byte[] message, long now) {
    char[] guess = RelayPassword.guessOf(message);

    // Not one the relay takes: a relay with no password, a message that isn't a well-formed PASSWORD, a session that has given one
    // already (one guess a session), or one sent anywhere but the control port
    if (checks == null || guess == null || s.password != PASSWORD_NOT_GIVEN || localPort != core.controlPort()) {
      if (guess != null) {
        Arrays.fill(guess, (char) 0);
      }

      return refused(27);
    }

    // The limits, in this order: one address, one key, one network, then everyone (spent only after those, as for handshakes), then room in
    // the checks' queue. The one that held is counted by its name, and names the key only if it was the key's own (Cap). ask wipes the
    // guess either way; when it isn't reached, it's wiped here. (Added 2026-12-03: a guess that finds the queue full has spent everyone's
    // token all the same, so right after a start it can put the next guess back by one token's time, 2.5 s. It did so before that day
    // too, and it is minor. To change it, ask checks.waiting() < PasswordChecks.MOST_WAITING before taking the token: only this thread
    // adds to the queue.)
    Cap held = !guessesFromAnAddress.allows(s.address, now) ? Cap.GUESSES_PER_ADDRESS
        : !guessesFromAKey.allows(s.player, now) ? Cap.GUESSES_PER_KEY
        : !guessesFromANetwork.allows(Networks.of(s.address), now) ? Cap.GUESSES_PER_NETWORK
        : !everyoneGuesses.take(now) || !checks.ask(s.key, guess) ? Cap.GUESSES_FROM_EVERYONE : null;

    if (held != null) {
      Arrays.fill(guess, (char) 0);
      tripped(held, s.player);
      end(s);
      return refused(26);
    }

    s.password = PASSWORD_BEING_CHECKED;
    s.guessedFrom = s.address;
    return List.of();
  }

  // A cap held (THE CAPS AN OPEN RELAY NEEDS, above): counted by its name. THE ONE PLACE THAT SAYS WHO: player is the key's id where it's
  // known (null before A1's reading proves it), and a line names its alias only as the top of this file says. Never the id itself.
  private void tripped(Cap cap, String player) {
    counts.tripped[cap.ordinal()]++;

    if (!cap.namesWho || player == null) {
      return;
    }

    String alias = approvals.aliasOf(player);

    if (alias == null || named.contains(cap.name() + " " + alias)) {
      return;
    }

    if (named.size() >= MOST_NAMED_A_MINUTE) {
      notNamed++;
      return;
    }

    named.add(cap.name() + " " + alias);
    namedLines.add("version 2: the cap on " + cap.words + " held for " + alias + " (an alias on this server only: the ban list takes it)");
  }

  // One fewer of something counted by key: the count goes down, and a count of 0 is taken out
  private static void less(Map<String, Integer> counted, String key) {
    int left = counted.getOrDefault(key, 1) - 1;

    if (left > 0) {
      counted.put(key, left);
    } else {
      counted.remove(key);
    }
  }

  // ----- A packet in

  @Override
  public List<Out> receive(int localPort, String address, int port, byte[] data, long now) {
    try {
      if (data == null || data.length > core.mostDatagramBytes()) {
        return refused(1);
      }

      if (localPort == core.controlPort()) {
        if (data.length == Fragments.DATAGRAM_BYTES) {
          return onHandshake(address, port, data, now);
        }

        return data.length == Channel.SEALED_BYTES ? onSealed(localPort, address, port, data, now) : refused(1);
      }

      if (!joinerPorts.contains(localPort)) {
        return List.of();
      }

      if (data.length == Channel.SEALED_BYTES && startsWith(data, TO_RELAY)) {
        return onSealed(localPort, address, port, data, now);
      }

      // Handshake B's datagrams, from game to game (CRYPTO.md section 8): exactly 1,200 bytes each, end to end, passed on unread
      if (data.length == Fragments.DATAGRAM_BYTES && startsWith(data, END_TO_END)) {
        return core.forward(localPort, address, port, data, now);
      }

      return data.length >= GAME_OVERHEAD && startsWith(data, GAME_MAGIC) ? core.forward(localPort, address, port, data, now) : refused(19);
    } catch (RuntimeException e) {
      // Nothing a packet holds should get here; if something does, the packet is dropped and the relay goes on
      counts.dropped++;
      return List.of();
    }
  }

  private List<Out> onHandshake(String address, int port, byte[] d, long now) {
    if (!startsWith(d, TO_RELAY)) {
      return refused(2);
    }

    if (d[4] != Fragments.VERSION) {
      return refused(3);
    }

    int kind = d[5] & 0xff;

    if (kind != COOKIE_ASK && kind != A1 && kind != A3) {
      return refused(4);
    }

    Fragments.Fragment f = Fragments.read(TO_RELAY, d);

    if (f == null) {
      return refused(6);
    }

    // The address's own share, before anything is hashed: checking a cookie is two HMAC-SHA-384s, and making one is one (ONE SOURCE'S
    // SHARE, above)
    if (!handshakesFromAnAddress.allows(address, now)) {
      counts.overLimit++;
      return List.of();
    }

    if (kind == COOKIE_ASK) {
      return cookieAsk(address, port, f, now);
    }

    if (!cookieIsGood(f.cookie(), address, port, f.id(), now)) {
      return refused(5);
    }

    return kind == A1 ? a1Fragment(address, port, f, now) : a3(address, port, f, now);
  }

  // ----- A0 and its cookie

  // A0 is fragment 0 of 1, of no bytes, with no cookie (CRYPTO.md 5.1, point 9). Its answer, A0': 'AVPR', 2, kind 2, 0, 0, the id (8),
  // the cookie (16), then 0 to 64 bytes. Nothing is kept: the cookie is made again to check it.
  private List<Out> cookieAsk(String address, int port, Fragments.Fragment f, long now) {
    if (f.count() != 1 || f.length() != 0 || !MessageDigest.isEqual(f.cookie(), new byte[Fragments.COOKIE_BYTES])) {
      return refused(6);
    }

    // The address and port's own share first, and only then everyone's, so a source over its share spends nothing of everyone's
    if (!asksFromASender.allows(address + "|" + port, now) || !asks.take(now)) {
      counts.overLimit++;
      return List.of();
    }

    counts.asked++;
    byte[] answer = new byte[COOKIE_ANSWER_BYTES];
    System.arraycopy(TO_RELAY, 0, answer, 0, 4);
    answer[4] = Fragments.VERSION;
    answer[5] = COOKIE;
    System.arraycopy(f.id(), 0, answer, 8, Fragments.ID_BYTES);
    System.arraycopy(cookieFor(address, port, f.id(), now, 0), 0, answer, 16, Fragments.COOKIE_BYTES);
    return List.of(new Out(core.controlPort(), address, port, answer));
  }

  // The cookie: HMAC-SHA-384, with a key of the relay's own made fresh each day, of the address, the port, the 10-second slot now is in
  // (or slotsBack before it) and the handshake's id, cut to 16 bytes (CRYPTO.md section 6). Only someone who gets packets at that address
  // and port can have seen it, and only the relay can make one.
  private byte[] cookieFor(String address, int port, byte[] id, long now, int slotsBack) {
    if (now - cookieKeyMadeAt >= COOKIE_KEY_LIFE_MILLISECONDS || now < cookieKeyMadeAt) {
      Noise.wipe(cookieKey);
      cookieKey = bytes.next(COOKIE_KEY_BYTES);
      cookieKeyMadeAt = now;
    }

    long slot = Math.floorDiv(now, limits.cookieSlotMilliseconds) - slotsBack;
    byte[] where = (address + "|" + port + "|" + slot + "|").getBytes(StandardCharsets.US_ASCII);
    return Arrays.copyOf(Hkdf.hmac(cookieKey, where, id), Fragments.COOKIE_BYTES);
  }

  // A cookie made for this address, port and id in this slot or the one before: 10 to 20 s old at most
  private boolean cookieIsGood(byte[] cookie, String address, int port, byte[] id, long now) {
    return MessageDigest.isEqual(cookie, cookieFor(address, port, id, now, 0)) || MessageDigest.isEqual(cookie, cookieFor(address, port, id, now, 1));
  }

  // ----- A1, A2 and A3

  private List<Out> a1Fragment(String address, int port, Fragments.Fragment f, long now) {
    if (f.length() != HandshakeA.A1_BYTES) {
      return refused(6);
    }

    String from = address + "|" + port;
    Assembling a = assembling.get(from);

    // One handshake at a time from an address and port: a new one there takes the place of the one before
    if (a != null && !MessageDigest.isEqual(a.id(), f.id())) {
      stopAssembling(from, a);
      a = null;
    }

    if (a == null) {
      if (assembling.size() >= limits.mostAssemblies || assemblingPerAddress.getOrDefault(address, 0) >= limits.mostAssembliesPerAddress) {
        counts.overLimit++;
        return List.of();
      }

      String network = Networks.of(address);

      if (assemblingPerNetwork.getOrDefault(network, 0) >= limits.mostAssembliesPerNetwork) {
        counts.overLimit++;
        tripped(Cap.ASSEMBLIES_PER_NETWORK, null);
        return List.of();
      }

      a = new Assembling(f.id(), address, new Fragments.Assembly(f), now);
      assembling.put(from, a);
      assemblingPerAddress.merge(address, 1, Integer::sum);
      assemblingPerNetwork.merge(network, 1, Integer::sum);
    }

    if (!a.assembly().add(f)) {
      stopAssembling(from, a);
      return refused(6);
    }

    if (!a.assembly().complete()) {
      return List.of();
    }

    stopAssembling(from, a);
    return onA1(address, port, f.id(), a.assembly().message(), now);
  }

  private void stopAssembling(String from, Assembling a) {
    assembling.remove(from);
    lessAssembling(a);
  }

  // One fewer A1 being put together from that address, and from its network
  private void lessAssembling(Assembling a) {
    less(assemblingPerAddress, a.address());
    less(assemblingPerNetwork, Networks.of(a.address()));
  }

  private List<Out> onA1(String address, int port, byte[] id, byte[] a1, long now) {
    byte[] a1Hash = Noise.sha384(a1);
    Answered seen = answered.get(hex(id));

    // The same A1 again, from the same place: the same A2, byte for byte. Another A1 under an id in use: nothing.
    if (seen != null) {
      if (seen.address.equals(address) && seen.port == port && MessageDigest.isEqual(seen.a1Hash, a1Hash)) {
        counts.again++;
        return send(seen.a2, address, port);
      }

      counts.overLimit++;
      return List.of();
    }

    // Too many sessions (refusal 20): refused here, at A1, and no session is ever ended to make room, so a flood can't push out games
    // already playing. A handshake waiting for A3 counts as one of its address's, so one address can't fill the table with A1s it never
    // finishes (CRYPTO.md section 17).
    if (sessions.size() + waiting.size() >= limits.mostSessions || heldPerAddress.getOrDefault(address, 0) >= limits.mostSessionsPerAddress) {
      return refused(20);
    }

    // And its network's, the same way (2026-12-02)
    String network = Networks.of(address);

    if (heldPerNetwork.getOrDefault(network, 0) >= limits.mostSessionsPerNetwork) {
      tripped(Cap.SESSIONS_PER_NETWORK, null);
      return refused(20);
    }

    // The address and port's share of handshakes started, then its network's, then everyone's: each spent only once the one before allows
    if (!starts.allows(address + "|" + port, now)) {
      counts.overLimit++;
      return List.of();
    }

    if (!startsFromANetwork.allows(network, now)) {
      counts.overLimit++;
      tripped(Cap.STARTS_PER_NETWORK, null);
      return List.of();
    }

    if (!everyoneStarts.take(now)) {
      counts.overLimit++;
      return List.of();
    }

    HandshakeA.Read read = HandshakeA.readA1(keys, region, a1, approvals::approved, random);
    HandshakeA.Responder responder = read.responder();

    if (responder == null) {
      return refused(read.refusal());
    }

    byte[] a2 = responder.a2();
    HandshakeA.Responder.Expected expected = responder.expect();
    String sessionKey = hex(expected.keys().sessionId());

    // 8 random bytes: two sessions with one id would need luck of 1 in 2 to the 64th, but it costs nothing to refuse it
    if (sessions.containsKey(sessionKey) || waiting.containsKey(sessionKey)) {
      expected.keys().split().wipe();
      counts.overLimit++;
      return List.of();
    }

    // Too many sessions of this key, from anywhere (2026-12-02): known only now, once A1's reading has proved whose key it is. Refusal 20
    // too, and the keys just made are wiped.
    if (heldPerKey.getOrDefault(responder.player(), 0) >= limits.mostSessionsPerKey) {
      expected.keys().split().wipe();
      tripped(Cap.SESSIONS_PER_KEY, responder.player());
      return refused(20);
    }

    List<byte[]> datagrams = Fragments.cut(TO_RELAY, A2, id, new byte[Fragments.COOKIE_BYTES], a2);
    Answered answer = new Answered(id.clone(), address, port, a1Hash, datagrams, now, responder.player(), expected);
    answered.put(hex(id), answer);
    waiting.put(sessionKey, answer);
    heldPerAddress.merge(address, 1, Integer::sum);
    heldPerNetwork.merge(network, 1, Integer::sum);
    heldPerKey.merge(answer.player, 1, Integer::sum);
    counts.started++;
    return send(datagrams, address, port);
  }

  private List<Out> send(List<byte[]> datagrams, String address, int port) {
    List<Out> out = new ArrayList<>();

    for (byte[] d : datagrams) {
      out.add(new Out(core.controlPort(), address, port, d.clone()));
    }

    return out;
  }

  private List<Out> a3(String address, int port, Fragments.Fragment f, long now) {
    if (f.count() != 1 || f.length() != HandshakeA.A3_BYTES) {
      return refused(6);
    }

    Answered answer = answered.get(hex(f.id()));

    if (answer == null || answer.expected == null) {
      counts.noSession++;
      return List.of();
    }

    // From another address and port than A1's (refusal 18): the cookie alone doesn't stop that, as anyone on the path can ask for a cookie
    // of its own with the game's id and copy the game's A3
    if (!answer.address.equals(address) || answer.port != port) {
      return refused(18);
    }

    // A tag, so compared in a time that says nothing about where it differs
    if (!MessageDigest.isEqual(f.part(), answer.expected.a3())) {
      if (++answer.badA3 >= MOST_BAD_A3) {
        giveUp(answer);
      }

      return refused(8);
    }

    take(answer, Channel.relaySide(answer.expected.keys(), now), address, port, now);
    return List.of();
  }

  // The keys are the game's: a session from them. The channel holds its own copies, so the handshake's are wiped. It keeps the place its
  // handshake held among its address's, its network's and its key's (A3 comes from A1's own address), so the counts aren't changed.
  private Session take(Answered answer, Channel channel, String address, int port, long now) {
    Session s = new Session(channel, answer.sessionKey, answer.player, address, port, now);
    sessions.put(s.key, s);
    waiting.remove(answer.sessionKey);
    answer.expected.keys().split().wipe();
    answer.expected = null;
    counts.finished++;
    return s;
  }

  private void giveUp(Answered answer) {
    if (answer.expected != null) {
      waiting.remove(answer.sessionKey);
      answer.expected.keys().split().wipe();
      answer.expected = null;
      letGo(answer.address, answer.player);
    }
  }

  // ----- A revoke (CRYPTO.md section 6, "A revoked player")

  // The player with this id is no longer approved: every session of theirs ends now, with every game they host and every joiner's port
  // they're an end of (RelayCore.endSession), and every handshake of theirs still waiting for A3 is given up. A new handshake of theirs
  // is refused at A1 already, since the approvals no longer say yes. Gives back how many sessions and handshakes ended. takeRevokes
  // calls it for each id the approvals give back, and for the player each alias names; a test may call it itself.
  public int revoke(String player) {
    int ended = 0;

    for (Session s : new ArrayList<>(sessions.values())) {
      if (s.player.equals(player)) {
        core.endSession(s);
        end(s);
        ended++;
      }
    }

    for (Answered answer : new ArrayList<>(waiting.values())) {
      if (answer.player.equals(player)) {
        giveUp(answer);
        ended++;
      }
    }

    // And the A2s kept for their A1s, so the same A1 sent again gets nothing either, rather than its A2 for the rest of its 10 s
    // (Secondary's review of the access store, 4.1). Nothing could have come of that A2, but a revoked player is answered by nothing.
    answered.values().removeIf(answer -> answer.player.equals(player));

    counts.revoked += ended;
    return ended;
  }

  // The approvals' revokes and bans since the last turn, each taken (revoke). An entry may be an alias (Alias.java: an open relay's ban
  // list may name one): each is looked up in one map of the aliases of every player the relay holds now, made once for the turn, so a
  // turn costs one HMAC a player held, however many aliases came. (Made again for each alias, against each session, a ban list at its
  // bound would have held the relay's one thread for minutes: 10,000 aliases times 10,000 sessions. A review's finding, 2026-12-03.)
  void takeRevokes() {
    Map<String, String> playerOfAlias = null;

    for (String who : approvals.takeRevoked()) {
      if (!Alias.isAlias(who)) {
        revoke(who);
        continue;
      }

      if (playerOfAlias == null) {
        playerOfAlias = aliasesHeld();
      }

      String player = playerOfAlias.get(who);

      if (player != null) {
        revoke(player);
      }
    }
  }

  // The alias of every player the relay holds now (a session, a handshake waiting for A3, an A2 kept), each made once
  private Map<String, String> aliasesHeld() {
    Map<String, String> out = new HashMap<>();
    Set<String> players = new HashSet<>();

    for (Session s : sessions.values()) {
      players.add(s.player);
    }

    for (Answered answer : answered.values()) {
      players.add(answer.player);
    }

    for (Answered answer : waiting.values()) {
      players.add(answer.player);
    }

    for (String player : players) {
      String alias = approvals.aliasOf(player);

      if (alias != null) {
        out.put(alias, player);
      }
    }

    return out;
  }

  // ----- Sealed messages

  private List<Out> onSealed(int localPort, String address, int port, byte[] d, long now) {
    if (!startsWith(d, TO_RELAY)) {
      return refused(2);
    }

    if (d[4] != Fragments.VERSION) {
      return refused(3);
    }

    byte[] id = Channel.sessionIdOf(d);

    if (id == null) {
      return refused(4);
    }

    String key = hex(id);
    Session s = sessions.get(key);
    byte[] message;

    if (s == null) {
      // A3 lost: the game's first sealed message, if it opens under the handshake's keys, is its confirmation (CRYPTO.md section 6)
      Answered answer = waiting.get(key);

      if (answer == null || localPort != core.controlPort()) {
        counts.noSession++;
        return List.of();
      }

      // As for A3 itself: only from A1's own address and port (refusal 18)
      if (!answer.address.equals(address) || answer.port != port) {
        return refused(18);
      }

      Channel candidate = Channel.relaySide(answer.expected.keys(), now);
      message = candidate.open(d, now);

      if (message == null) {
        Channel.Refusal why = candidate.lastRefusal();
        candidate.wipe();

        // Counted with A3's own failures, to the same most: a handshake can't be tried for ever this way either (Secondary's read of the
        // server, 7.3)
        if (++answer.badA3 >= MOST_BAD_A3) {
          giveUp(answer);
        }

        return refusedFor(why);
      }

      s = take(answer, candidate, address, port, now);
    } else {
      message = s.channel.open(d, now);

      if (message == null) {
        List<Out> none = refusedFor(s.channel.lastRefusal());

        if (s.channel.over(now)) {
          end(s);
        }

        return none;
      }

      // Where its sender is now, as the control port sees it (a joiner's port keeps its own ends, in RelayCore)
      if (localPort == core.controlPort()) {
        s.address = address;
        s.port = port;
      }
    }

    s.heardAt = now;
    counts.opened++;

    // A RELAY'S PASSWORD (usePassword, above): a PASSWORD is the relay's own, never the core's (wiped here as everything opened is); and
    // while a relay asks for a password, a session's HOST_OPEN and JOIN wait for its password to be right
    int type = message.length == Protocol.MESSAGE_BYTES ? message[5] & 0xff : -1;

    if (type == Protocol.Type.PASSWORD) {
      try {
        return guessed(localPort, s, message, now);
      } finally {
        Noise.wipe(message);
      }
    }

    if (checks != null && s.password != PASSWORD_RIGHT && (type == Protocol.Type.HOST_OPEN || type == Protocol.Type.JOIN)) {
      Noise.wipe(message);
      return refused(25);
    }

    // The message in the clear is a room's token, a joiner's ticket or a pass: wiped once the core has read it, which keeps copies of
    // only what it needs (Protocol.decode copies every field). Secondary's read of the server, 6.2.
    try {
      return sealAll(core.fromSession(localPort, address, port, s, message, now), now);
    } finally {
      Noise.wipe(message);
    }
  }

  private List<Out> refusedFor(Channel.Refusal why) {
    switch (why) {
      case REPLAYED:
        return refused(9);
      case OVER:
        return refused(16);
      case SHAPE:
        return refused(4);
      default:
        return refused(8);
    }
  }

  // RelayCore's answers to a sealed message, each sealed under the session it's for, and its plaintext wiped once sealed (6.2). Every one
  // of them has its session: an answer goes to an end, and every end a version 2 core has came from a sealed message. One that came
  // without a session, or with something that isn't one, is dropped and counted, never sent as it is: so "no plaintext, ever" doesn't
  // rest on how RelayCore happens to work today (Secondary's read of the server, 7.1). The games' own packets never come here: they're
  // passed on from a joiner's port by RelayCore.forward, unread.
  List<Out> sealAll(List<Out> outs, long now) {
    List<Out> sealed = new ArrayList<>();

    for (Out o : outs) {
      if (!(o.session() instanceof Session to)) {
        Noise.wipe(o.data());
        counts.unsealed++;
        continue;
      }

      byte[] d = to.channel.seal(o.data(), now);
      Noise.wipe(o.data());

      // A session at its end seals nothing: its end needs a new handshake, and the answer is dropped
      if (d == null) {
        end(to);
      } else {
        sealed.add(new Out(o.from(), o.address(), o.port(), d));
      }
    }

    return sealed;
  }

  private void end(Session s) {
    if (sessions.remove(s.key) != null) {
      letGo(s.firstAddress, s.player);
      s.channel.wipe();
      counts.ended++;
    }
  }

  // One fewer session, or handshake waiting for A3, held by an address, its network and a player's key
  private void letGo(String address, String player) {
    less(heldPerAddress, address);
    less(heldPerNetwork, Networks.of(address));
    less(heldPerKey, player);
  }

  // ----- Time

  @Override
  public List<String> tick(long now) {
    // The revokes and bans first, so a revoked or banned player's sessions end within a turn of it (CRYPTO.md section 6)
    takeRevokes();

    // A password relay's verdicts since the last turn (usePassword): right, the session may host and join; wrong, it ends (refusal 24).
    // A session that ended while its guess was checked is gone, and its verdict with it
    if (checks != null) {
      for (PasswordChecks.Verdict verdict : checks.take()) {
        Session s = sessions.get(verdict.session());

        if (s == null) {
          continue;
        }

        if (verdict.right()) {
          s.password = PASSWORD_RIGHT;
          counts.passwordsRight++;
          guessesFromAnAddress.giveBack(s.guessedFrom, now);
          guessesFromAKey.giveBack(s.player, now);
          guessesFromANetwork.giveBack(Networks.of(s.guessedFrom), now);
        } else {
          end(s);
          counts.refused[24]++;
        }
      }
    }

    // The games next: one that has just ended no longer holds its host's session below
    List<String> lines = core.tick(now);
    List<String> out = new ArrayList<>(namedLines);
    namedLines.clear();

    for (Iterator<Map.Entry<String, Assembling>> it = assembling.entrySet().iterator(); it.hasNext();) {
      Assembling a = it.next().getValue();

      if (now - a.startedAt() >= limits.assemblyMilliseconds || now < a.startedAt()) {
        it.remove();
        lessAssembling(a);
        counts.refused[7]++;
      }
    }

    for (Iterator<Answered> it = answered.values().iterator(); it.hasNext();) {
      Answered answer = it.next();

      if (now - answer.madeAt >= limits.answerMilliseconds || now < answer.madeAt) {
        if (answer.expected != null) {
          giveUp(answer);
          counts.refused[7]++;
        }

        it.remove();
      }
    }

    Set<Object> held = core.sessionsInUse();

    for (Session s : new ArrayList<>(sessions.values())) {
      boolean inUse = held.contains(s);
      s.heldAGame |= inUse;
      boolean idle = !inUse && now - s.heardAt >= limits.sessionIdleMilliseconds;

      // A session is for playing: one nothing has held gameWithinMilliseconds after A3 ends (2026-12-02)
      boolean noGame = !s.heldAGame && (now - s.madeAt >= limits.gameWithinMilliseconds || now < s.madeAt);

      if (s.channel.over(now) || idle || noGame) {
        if (noGame && !idle && !s.channel.over(now)) {
          tripped(Cap.NO_GAME, s.player);
        }

        end(s);
      }
    }

    if (!lines.isEmpty()) {
      out.add(lines.get(0) + "; " + line());
    }

    return out;
  }

  @Override
  public String countsLine(long now) {
    return core.countsLine(now) + "; " + line();
  }

  // Version 2's own counts since the last line, then cleared: counts only, never an address or a key
  private String line() {
    Counts c = counts;
    StringBuilder refusals = new StringBuilder();

    for (int i = 1; i <= REFUSALS; i++) {
      if (c.refused[i] > 0) {
        refusals.append(refusals.length() > 0 ? ", " : "").append(c.refused[i]).append(" of ").append(i);
      }
    }

    counts = new Counts();
    String notNamedNow = notNamed > 0 ? " (" + notNamed + " more not named, past " + MOST_NAMED_A_MINUTE + " a minute)" : "";
    named.clear();
    notNamed = 0;
    return "version 2: " + c.asked + " cookies asked, " + c.started + " handshakes started, " + c.again + " A2s sent again, " + c.finished
        + " finished, " + c.ended + " sessions ended, " + c.opened + " sealed messages opened, " + c.passwordsRight
        + " passwords right; refused (by CRYPTO.md section 16's numbers): "
        + (refusals.length() > 0 ? refusals : "none") + "; " + c.overLimit + " over a limit, " + c.noSession + " for no session, " + c.dropped
        + " dropped, " + c.unsealed + " answers with no session dropped unsent, " + c.revoked + " ended by a revoke. Now " + sessions.size()
        + " sessions, " + assembling.size() + " A1s being put together, " + waiting.size() + " waiting for A3; caps that held: "
        + capsLine(c) + notNamedNow;
  }

  // How often each cap held, by name: "none", or "3 of sessions from one network, 1 of sessions of one key"
  private static String capsLine(Counts c) {
    StringBuilder out = new StringBuilder();

    for (Cap cap : Cap.values()) {
      if (c.tripped[cap.ordinal()] > 0) {
        out.append(out.length() > 0 ? ", " : "").append(c.tripped[cap.ordinal()]).append(" of ").append(cap.words);
      }
    }

    return out.length() > 0 ? out.toString() : "none";
  }
}
