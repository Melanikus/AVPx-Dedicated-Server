package avpx;

import avpx.crypto.MlKem;
import avpx.crypto.Pbkdf2;
import avpx.crypto.P384;
import avpx.list.Json;
import avpx.list.Listings;
import avpx.relay.Pass;
import avpx.v2.HandshakeA;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

// The server's settings, from a JSON file, each one checked against its limits before anything starts. Written 2026-11-08 by Melanikus
// for AVPx Dedicated Server, from settings.js.
//
// The file is the machine owner's, not the internet's, but a wrong setting must still stop the server with a plain reason, never start
// it half-right. Every setting is named here with what it may be; a setting the file doesn't name takes its default, and a name this
// doesn't know is refused (it's most likely a typing mistake). The file is read with the same strict JSON reader as the list's bodies
// (Json.java), only allowed to nest, so it's ASCII, with no true, false or null.
//
// Every machine runs the same code, and every machine runs a relay. The settings say which region its relay is, and whether this machine
// runs the list too ("list" there) or not (no "list"). PROTOCOL.md says what a region and a pass key are.
//
//   region         this relay's region name                          1 to 16 small letters, digits and -, such as "virginia"; required
//   passKey        this relay's pass key, as 64 hex digits           32 random bytes (openssl rand -hex 32); required, never all 0
//   aliasKey       an open relay's alias secret, as 64 hex digits    32 random bytes (openssl rand -hex 32), never all 0, made on the
//                                                                    machine and never logged: a key that trips a cap is logged only as
//                                                                    its alias (v2/Alias.java). Required with "access": "open", and only
//                                                                    there
//   relayAddress   the address the relay listens on                  an IPv4 address, default "0.0.0.0" (all of the machine's)
//   controlPort    the relay's control port                          1024 to 65535, default 27500
//   relayPorts     the relay's ports for joiners, "first-last"       1024 to 65535, 1 to 4000 of them, default "27501-27564"
//   logFile        where the log goes as well as the screen          a path, or "" for the screen only; default ""
//   protocol       which protocol the relay speaks                   1 (PROTOCOL.md) or 2 (CRYPTO.md); default 1. One only: version 2
//                                                                    is a new deployment, with no mixing of the two
//   staticKeys     the relay's static keys, for protocol 2           an object, below; required for protocol 2, refused for 1
//   access         who may play here, with protocol 2                "open" (anyone, by the key their game sends by itself, unless the
//                                                                    ban list names it; added 2026-12-02), the default; or "approved"
//                                                                    (LEGACY: only the players the server's owner approved, through the
//                                                                    access store, by the access code a game showed until 2026-12-02;
//                                                                    games since show none, so such a relay takes no new player). A
//                                                                    server only for friends is open, with a password. Protocol 2 only
//   accessFolder   the access store's folder (AccessStore.java)      a path, or "" for none; default "". Required for protocol 2 with
//                                                                    "access": "approved" (CRYPTO.md section 6); not used when open.
//                                                                    With none, the list answers access requests "closed". The deploy
//                                                                    makes it, owned by the server's user, 0700
//   banList        an open relay's ban list (access/BanList.java)    a path, or "" for none; default "". Only with "access": "open". A
//                                                                    plain file the operator keeps: one key a line, explained at its top
//   password       an optional password, for protocol 2              an object, below; leave it out for none. The game sends the password
//                                                                    sealed inside its handshake-A session, never in clear; the file
//                                                                    holds only its salted slow hash
//   list           the list, if this machine runs it                 an object, below; leave it out on a machine that doesn't
//
// The static keys (CRYPTO.md section 4) prove the relay in handshake A; their public halves go in the signed directory.
// java/tools/MakeRelayKeys.java makes them, all three at once:
//   p384Private    its P-384 private key's number                    96 hex digits, small letters
//   p384Public     its P-384 public key (04, then x and y)           194 hex digits; it must be p384Private's own (P384.pair)
//   mlkemSeed      its ML-KEM-1024 key's seed, FIPS 203's d then z   128 hex digits: the key pair is made from it each start
//
// The password (optional, added 2026-12-02: a server only for those who know it): never the password itself, only its
// PBKDF2-HMAC-SHA256 hash (Java SE's own), which java/tools/MakeRelayPassword.java makes from the password the operator types:
//   salt           16 random bytes, new for each password            32 hex digits, small letters, not all 0
//   iterations     how many rounds PBKDF2 runs                       100,000 to 600,000 (what the tool makes)
//   hash           PBKDF2's 32 bytes for the password and salt       64 hex digits, small letters, not all 0
//
// The list:
//   address        the address the HTTPS list listens on             an IPv4 address, default "0.0.0.0"
//   port           the HTTPS list's port                             1 to 65535, default 443
//   certFile       the certificate, with its chain, PEM              a path; required
//   keyFile        its private key, PEM                              a path; required
//   relays         every relay the list knows, 1 to 16 of them:      required, and must name this machine's own region
//                  { region, host (its DNS name, never an address), port (its control port), passKey (that relay's pass key),
//                    p384 and mlkem (a version 2 relay's static PUBLIC keys, 194 and 3,136 hex digits, both or neither),
//                    password (1 when that version 2 relay asks every player for its password, as its own settings say: it must
//                    match them, or its players are never asked, or asked for nothing; 0, or left out, when it doesn't) }.
//                  This machine's own relay leaves passKey out: it's the passKey above, so the one secret is written once. It leaves
//                  p384 and mlkem out too: with protocol 2 they're the public halves of staticKeys above, and with 1 it has none.
//                  And it leaves password out: it asks for one exactly when "password" above is given.
//                  Another version 2 relay's come from MakeRelayKeys's PUBLIC lines, run on that relay. Each is checked as a key
//                  before anything starts: the P-384 key a point on the curve, the ML-KEM key FIPS 203's modulus check. GET
//                  /v1/relay-keys gives a game exactly these (CRYPTO.md section 12.1).
//
// The file holds pass keys, so it's readable only by root and the server's own user (deploy/README.md).
public final class Settings {
  private static final Set<String> NAMES = Set.of("region", "passKey", "relayAddress", "controlPort", "relayPorts", "logFile", "protocol",
      "staticKeys", "access", "accessFolder", "banList", "aliasKey", "password", "list");
  private static final Set<String> STATIC_KEY_NAMES = Set.of("p384Private", "p384Public", "mlkemSeed");
  private static final Set<String> PASSWORD_NAMES = Set.of("salt", "iterations", "hash");
  private static final Pattern HEX = Pattern.compile("[0-9a-f]*");
  private static final Set<String> LIST_NAMES = Set.of("address", "port", "certFile", "keyFile", "relays");
  private static final Set<String> RELAY_NAMES = Set.of("region", "host", "port", "passKey", "p384", "mlkem", "password");

  private static final String DEFAULT_ADDRESS = "0.0.0.0";
  private static final int DEFAULT_CONTROL_PORT = 27500;
  private static final String DEFAULT_RELAY_PORTS = "27501-27564";
  private static final int DEFAULT_LIST_PORT = 443;
  private static final int LEAST_RELAY_PORT = 1024;
  private static final int MOST_RELAY_PORTS = 4000;
  private static final int MOST_RELAYS = 16;
  private static final int MOST_HOST_LENGTH = 63;
  private static final int MOST_PATH_LENGTH = 260;
  // 16 relays, each with every field at its longest and both public keys (15 of them: the list's own takes its keys from staticKeys),
  // each with "password": 1, and every other setting at its longest, come to 55,552 bytes written with no spaces. 64 KB leaves room for
  // the spaces and line ends a person puts in (SettingsTest.java checks both fit).
  private static final int MOST_SETTINGS_BYTES = 64 * 1024;
  private static final int MOST_NAME_SHOWN = 40;
  public static final int PASSWORD_SALT_BYTES = 16;
  // PBKDF2-HMAC-SHA-256's one block, as Pbkdf2.java makes it: written once, there (CODING-STANDARD rule 9)
  public static final int PASSWORD_HASH_BYTES = Pbkdf2.HASH_BYTES;
  public static final int LEAST_PASSWORD_ITERATIONS = 100_000;
  // At most what MakeRelayPassword makes: one check is about 116 ms on a fast desktop (i9-13900HX, measured 2026-12-03) and some times
  // that on a small server. The checks' queue holds 8 and one runs (PasswordChecks), so a friend waits at most nine checks, which must
  // stay well inside the 15 s a session has to hold a game (SealedRelay.Limits.gameWithinMilliseconds), or it ends before the game opens
  public static final int MOST_PASSWORD_ITERATIONS = 600_000;

  // The file's own object, the list's object in it, the list of relays in that, and each relay's object
  private static final int FILE_DEPTH = 4;

  private static final Pattern PASS_KEY = Pattern.compile("[0-9a-f]{64}");
  private static final Pattern ALL_ZERO = Pattern.compile("0+");
  private static final Pattern RANGE = Pattern.compile("([0-9]{4,5})-([0-9]{4,5})");
  // An IPv4 address as four numbers 0 to 255 with no 0 in front, as Node's net.isIPv4 takes them
  private static final Pattern IPV4 = Pattern.compile("((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])\\.){3}"
      + "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])");
  private static final Pattern HOST = Pattern.compile("[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)*");
  // Its last part starts with a letter; \z is the very end (Java's $ would also match before a line break at the end)
  private static final Pattern HOST_LAST_PART = Pattern.compile("(^|\\.)[A-Za-z][A-Za-z0-9-]*\\z");

  // A setting that isn't right, with the reason, which always starts "settings: "
  public static final class Refused extends Exception {
    private static final long serialVersionUID = 1L;

    Refused(String words) {
      super("settings: " + words);
    }
  }

  // A password's salted slow hash (PBKDF2-HMAC-SHA256), as the settings hold it. The arrays are the record's own: never changed.
  public record Password(byte[] salt, int iterations, byte[] hash) {
  }

  // The list's own settings, if this machine runs the list
  public record ListSettings(String address, int port, String certFile, String keyFile, List<Listings.Relay> relays) {
  }

  private final String region;
  private final byte[] passKey;
  private final String relayAddress;
  private final int controlPort;
  private final int[] relayPorts;
  private final String logFile;
  private final int protocol;
  private final HandshakeA.RelayKeys staticKeys;
  private final boolean open;
  private final String accessFolder;
  private final String banList;
  private final byte[] aliasKey;
  private final Password password;
  private final ListSettings list;

  private Settings(String region, byte[] passKey, String relayAddress, int controlPort, int[] relayPorts, String logFile, int protocol,
      HandshakeA.RelayKeys staticKeys, boolean open, String accessFolder, String banList, byte[] aliasKey, Password password,
      ListSettings list) {
    this.region = region;
    this.passKey = passKey;
    this.relayAddress = relayAddress;
    this.controlPort = controlPort;
    this.relayPorts = relayPorts;
    this.logFile = logFile;
    this.protocol = protocol;
    this.staticKeys = staticKeys;
    this.open = open;
    this.accessFolder = accessFolder;
    this.banList = banList;
    this.aliasKey = aliasKey;
    this.password = password;
    this.list = list;
  }

  // Whether anyone may play here ("access": "open"), or only the players the server's owner approved
  public boolean open() {
    return open;
  }

  // The access store's folder, or "" for none (protocol 1, or an open relay)
  public String accessFolder() {
    return accessFolder;
  }

  // An open relay's ban list file, or "" for none
  public String banList() {
    return banList;
  }

  // An open relay's alias secret (32 bytes), or null on a relay that isn't open
  public byte[] aliasKey() {
    return aliasKey == null ? null : aliasKey.clone();
  }

  // The password's salted slow hash, or null for none
  public Password password() {
    return password;
  }

  // 1 or 2
  public int protocol() {
    return protocol;
  }

  // The relay's static keys, for protocol 2; null for protocol 1
  public HandshakeA.RelayKeys staticKeys() {
    return staticKeys;
  }

  public String region() {
    return region;
  }

  public byte[] passKey() {
    return passKey.clone();
  }

  public String relayAddress() {
    return relayAddress;
  }

  public int controlPort() {
    return controlPort;
  }

  public int[] relayPorts() {
    return relayPorts.clone();
  }

  public String logFile() {
    return logFile;
  }

  // The list's settings, or null on a machine that doesn't run the list
  public ListSettings list() {
    return list;
  }

  // ----- Each kind of setting

  // Refuses any name in `given` that `known` doesn't have
  private static void onlyKnown(Map<String, Object> given, Set<String> known, String where) throws Refused {
    for (String name : given.keySet()) {
      if (!known.contains(name)) {
        String shown = Json.write(name);
        throw new Refused("there's no setting called " + shown.substring(0, Math.min(shown.length(), MOST_NAME_SHOWN)) + where);
      }
    }
  }

  private static int port(Object value, String name, int least) throws Refused {
    if (!(value instanceof Long n) || n < least || n > 65535) {
      throw new Refused(name + " must be a whole number from " + least + " to 65535");
    }

    return n.intValue();
  }

  private static String path(Object value, String name, boolean required) throws Refused {
    if (value == null || (value instanceof String empty && empty.isEmpty())) {
      if (required) {
        throw new Refused(name + " is required");
      }

      return "";
    }

    // The reader takes no control character, so a path can't hold one
    if (!(value instanceof String text) || text.length() > MOST_PATH_LENGTH) {
      throw new Refused(name + " must be a path, at most 260 characters");
    }

    return text;
  }

  private static String region(Object value, String name) throws Refused {
    if (!(value instanceof String text) || !Pass.isRegion(text)) {
      throw new Refused(name + " must be 1 to 16 small letters, digits and -");
    }

    return text;
  }

  // A pass key from its 64 hex digits, as 32 bytes. All zeros is refused: it's what a key left unset would look like.
  private static byte[] passKey(Object value, String name) throws Refused {
    if (!(value instanceof String text) || !PASS_KEY.matcher(text).matches() || ALL_ZERO.matcher(text).matches()) {
      throw new Refused(name + " must be 64 hex digits, small letters, made at random (openssl rand -hex 32)");
    }

    return HexFormat.of().parseHex(text);
  }

  // A key's bytes, from exactly 2 hex digits (small letters) for each, and never all 0
  private static byte[] keyBytes(Object value, String name, int bytes) throws Refused {
    if (!(value instanceof String text) || text.length() != 2 * bytes || !HEX.matcher(text).matches()
        || ALL_ZERO.matcher(text).matches()) {
      throw new Refused(name + " must be " + (2 * bytes) + " hex digits, small letters, and not all 0 (java/tools/MakeRelayKeys.java "
          + "makes it)");
    }

    return HexFormat.of().parseHex(text);
  }

  // A version 2 relay's static keys, each held to what it must be before the relay could use it
  private static HandshakeA.RelayKeys staticKeys(Object value) throws Refused {
    Map<String, Object> given = value instanceof Map ? Json.object(value) : null;

    if (given == null) {
      throw new Refused("staticKeys must be an object");
    }

    onlyKnown(given, STATIC_KEY_NAMES, " in staticKeys");
    byte[] number = keyBytes(given.get("p384Private"), "staticKeys.p384Private", P384.SECRET_BYTES);
    byte[] point = keyBytes(given.get("p384Public"), "staticKeys.p384Public", P384.PUBLIC_BYTES);
    byte[] seed = keyBytes(given.get("mlkemSeed"), "staticKeys.mlkemSeed", MlKem.SEED_BYTES);

    try {
      KeyPair p384 = P384.pair(number, point);

      if (p384 == null) {
        throw new Refused("staticKeys.p384Private and staticKeys.p384Public must be the two halves of one P-384 key");
      }

      KeyPair kem = MlKem.fromSeed(seed);

      if (kem == null) {
        throw new Refused("staticKeys.mlkemSeed: this Java can't make an ML-KEM-1024 key from a seed as FIPS 203 says");
      }

      return HandshakeA.RelayKeys.of(p384, kem);
    } finally {
      Arrays.fill(number, (byte) 0);
      Arrays.fill(seed, (byte) 0);
    }
  }

  // Bytes from exactly 2 hex digits (small letters) for each, never all 0
  private static byte[] passwordBytes(Object value, String name, int bytes) throws Refused {
    if (!(value instanceof String text) || text.length() != 2 * bytes || !HEX.matcher(text).matches() || ALL_ZERO.matcher(text).matches()) {
      throw new Refused(name + " must be " + (2 * bytes) + " hex digits, small letters, and not all 0 (java/tools/MakeRelayPassword.java "
          + "makes it)");
    }

    return HexFormat.of().parseHex(text);
  }

  // A password's salted slow hash, each part held to what it must be
  private static Password password(Object value) throws Refused {
    Map<String, Object> given = value instanceof Map ? Json.object(value) : null;

    if (given == null) {
      throw new Refused("password must be an object: java/tools/MakeRelayPassword.java makes it");
    }

    onlyKnown(given, PASSWORD_NAMES, " in password");
    byte[] salt = passwordBytes(given.get("salt"), "password.salt", PASSWORD_SALT_BYTES);
    Object rounds = given.get("iterations");

    if (!(rounds instanceof Long n) || n < LEAST_PASSWORD_ITERATIONS || n > MOST_PASSWORD_ITERATIONS) {
      throw new Refused("password.iterations must be a whole number from " + LEAST_PASSWORD_ITERATIONS + " to " + MOST_PASSWORD_ITERATIONS
          + ": more would keep a friend waiting behind the other checks past the time a session has to hold a game");
    }

    byte[] hash = passwordBytes(given.get("hash"), "password.hash", PASSWORD_HASH_BYTES);
    return new Password(salt, n.intValue(), hash);
  }

  // Another version 2 relay's two static public keys, from its list.relays entry: both or neither (neither is a version 1 relay). Each
  // must be a key the game could use: P384.decode and MlKem.decode make the same checks handshake A's own reading does.
  private static byte[][] publicKeys(Map<String, Object> r, String where) throws Refused {
    boolean hasP384 = r.containsKey("p384");
    boolean hasKem = r.containsKey("mlkem");

    if (!hasP384 && !hasKem) {
      return new byte[][] {null, null};
    }

    if (!hasP384 || !hasKem) {
      throw new Refused(where + " must give both p384 and mlkem (a version 2 relay), or neither (a version 1 relay)");
    }

    byte[] p384 = keyBytes(r.get("p384"), where + ".p384", P384.PUBLIC_BYTES);
    byte[] kem = keyBytes(r.get("mlkem"), where + ".mlkem", MlKem.ENCAPSULATION_KEY_BYTES);

    if (P384.decode(p384) == null) {
      throw new Refused(where + ".p384 must be a P-384 public key: 04, then x and y, a point on the curve");
    }

    if (MlKem.decode(kem) == null) {
      throw new Refused(where + ".mlkem must be an ML-KEM-1024 encapsulation key that passes FIPS 203's check");
    }

    return new byte[][] {p384, kem};
  }

  private static String address(Object value, String name) throws Refused {
    if (!(value instanceof String text) || !IPV4.matcher(text).matches()) {
      throw new Refused(name + " must be an IPv4 address");
    }

    return text;
  }

  // A relay's DNS name, never an address, so a relay can move to another machine without a game update: letters, digits and -, in parts
  // joined by dots, and the last part starts with a letter. No real top-level domain starts with a digit, while every way of writing an
  // IPv4 address ends in a number (1.2.3.4, and forms some resolvers also take as addresses, such as 0x7f.0.0.1), so this refuses them
  // all, and IPv6 has colons, which no name has.
  private static String host(Object value, String name) throws Refused {
    if (!(value instanceof String text) || text.length() > MOST_HOST_LENGTH || !HOST.matcher(text).matches()
        || !HOST_LAST_PART.matcher(text).find()) {
      throw new Refused(name + " must be a DNS name, 1 to " + MOST_HOST_LENGTH + " characters, not an address");
    }

    return text;
  }

  // Another relay's "password" in list.relays: 1 when it asks every player for its password, 0 or left out when it doesn't. Only a
  // version 2 relay can ask: the password travels in its sealed channel (CRYPTO.md section 7), and a version 1 relay has none
  private static boolean asksForPassword(Map<String, Object> r, String where, boolean version2) throws Refused {
    if (!r.containsKey("password")) {
      return false;
    }

    if (!(r.get("password") instanceof Long n) || (n != 0 && n != 1)) {
      throw new Refused(where + ".password must be 1 (that relay asks every player for its password) or 0 (it doesn't)");
    }

    if (n == 1 && !version2) {
      throw new Refused(where + ".password is for a version 2 relay (one with p384 and mlkem): a version 1 relay has no sealed channel "
          + "to carry it");
    }

    return n == 1;
  }

  // ownKeys: this machine's own relay's static keys with protocol 2, or null with protocol 1. ownAsks: whether it asks every player for
  // its password (its "password" is given)
  private static ListSettings parseList(Object value, String ownRegion, byte[] ownKey, HandshakeA.RelayKeys ownKeys, boolean ownAsks)
      throws Refused {
    Map<String, Object> given = Json.object(value);

    if (given == null) {
      throw new Refused("list must be an object, or left out");
    }

    onlyKnown(given, LIST_NAMES, " in list");
    String listAddress = address(given.getOrDefault("address", DEFAULT_ADDRESS), "list.address");
    List<Object> relays = Json.list(given.get("relays"));

    if (relays == null || relays.isEmpty() || relays.size() > MOST_RELAYS) {
      throw new Refused("list.relays must be a list of 1 to " + MOST_RELAYS + " relays");
    }

    List<Listings.Relay> out = new ArrayList<>();
    Set<String> regions = new HashSet<>();

    for (int k = 0; k < relays.size(); k++) {
      String where = "list.relays[" + k + "]";
      Map<String, Object> r = Json.object(relays.get(k));

      if (r == null) {
        throw new Refused(where + " must be an object");
      }

      onlyKnown(r, RELAY_NAMES, " in " + where);
      String itsRegion = region(r.get("region"), where + ".region");
      boolean own = itsRegion.equals(ownRegion);

      if (own && r.containsKey("passKey")) {
        throw new Refused(where + " is this machine's own relay, so it leaves passKey out (it's the passKey above)");
      }

      if (own && (r.containsKey("p384") || r.containsKey("mlkem"))) {
        throw new Refused(where + " is this machine's own relay, so it leaves p384 and mlkem out (with protocol 2 they come from "
            + "staticKeys above)");
      }

      if (own && r.containsKey("password")) {
        throw new Refused(where + " is this machine's own relay, so it leaves password out (it asks for one when \"password\" above "
            + "is given)");
      }

      String itsHost = host(r.get("host"), where + ".host");
      int itsPort = port(r.get("port"), where + ".port", 1);
      byte[] itsKey = own ? ownKey.clone() : passKey(r.get("passKey"), where + ".passKey");
      byte[][] itsPublic = own ? (ownKeys == null ? new byte[][] {null, null} : new byte[][] {ownKeys.p384Public().clone(),
          ownKeys.kemPublic().clone()}) : publicKeys(r, where);

      if (!regions.add(itsRegion)) {
        throw new Refused("list.relays must name each region once");
      }

      boolean itsPassword = own ? ownAsks : asksForPassword(r, where, itsPublic[0] != null);
      out.add(new Listings.Relay(itsRegion, itsHost, itsPort, itsKey, itsPublic[0], itsPublic[1], itsPassword));
    }

    if (!regions.contains(ownRegion)) {
      throw new Refused("list.relays must name this machine's own region, or its own games could not be listed");
    }

    return new ListSettings(listAddress, port(given.getOrDefault("port", (long) DEFAULT_LIST_PORT), "list.port", 1),
        path(given.get("certFile"), "list.certFile", true), path(given.get("keyFile"), "list.keyFile", true), List.copyOf(out));
  }

  // The settings from a file's bytes, every setting checked, or Refused with the reason
  public static Settings parse(byte[] bytes) throws Refused {
    if (bytes.length > MOST_SETTINGS_BYTES) {
      throw new Refused("the file must be text, at most 64 KB");
    }

    Object value;

    try {
      value = Json.read(bytes, FILE_DEPTH);
    } catch (Json.Bad e) {
      throw new Refused("the file must be JSON as this server reads it (ASCII, no true, false or null): " + e.getMessage());
    }

    Map<String, Object> given = Json.object(value);

    if (given == null) {
      throw new Refused("the file must be a JSON object");
    }

    onlyKnown(given, NAMES, "");
    String ownRegion = region(given.get("region"), "region");
    byte[] ownKey = passKey(given.get("passKey"), "passKey");
    String relayAddress = address(given.getOrDefault("relayAddress", DEFAULT_ADDRESS), "relayAddress");
    int controlPort = port(given.getOrDefault("controlPort", (long) DEFAULT_CONTROL_PORT), "controlPort", LEAST_RELAY_PORT);
    Object ports = given.getOrDefault("relayPorts", DEFAULT_RELAY_PORTS);
    Matcher range = ports instanceof String text ? RANGE.matcher(text) : null;

    if (range == null || !range.matches()) {
      throw new Refused("relayPorts must be \"first-last\", such as \"27501-27564\"");
    }

    // Each is 4 or 5 digits (RANGE), read without anything that could throw; port() then holds it to its range
    int first = port(Json.digitsValue(range.group(1), Json.MOST_WHOLE), "relayPorts' first", LEAST_RELAY_PORT);
    int last = port(Json.digitsValue(range.group(2), Json.MOST_WHOLE), "relayPorts' last", LEAST_RELAY_PORT);

    if (last < first || last - first + 1 > MOST_RELAY_PORTS) {
      throw new Refused("relayPorts must go up, and be at most " + MOST_RELAY_PORTS + " ports");
    }

    if (controlPort >= first && controlPort <= last) {
      throw new Refused("controlPort must not be one of relayPorts");
    }

    int[] relayPorts = new int[last - first + 1];

    for (int p = first; p <= last; p++) {
      relayPorts[p - first] = p;
    }

    String logFile = path(given.get("logFile"), "logFile", false);
    Object protocolGiven = given.getOrDefault("protocol", 1L);

    if (!(protocolGiven instanceof Long p) || (p != 1 && p != 2)) {
      throw new Refused("protocol must be 1 or 2");
    }

    int protocol = p.intValue();

    if (protocol == 2 && !given.containsKey("staticKeys")) {
      throw new Refused("staticKeys are needed for protocol 2: java/tools/MakeRelayKeys.java makes them");
    }

    if (protocol == 1 && given.containsKey("staticKeys")) {
      throw new Refused("staticKeys are for protocol 2 only");
    }

    HandshakeA.RelayKeys keys = protocol == 2 ? staticKeys(given.get("staticKeys")) : null;
    // A version 2 relay is open unless its settings say "approved", which is legacy (2026-12-02): games since show no access code, so
    // such a relay can take no new player. Version 1 has no access of its own, so it's never open.
    boolean accessNamed = given.containsKey("access");
    Object accessGiven = accessNamed ? given.get("access") : protocol == 2 ? "open" : "approved";

    if (!"approved".equals(accessGiven) && !"open".equals(accessGiven)) {
      throw new Refused("access must be \"approved\" or \"open\"");
    }

    boolean open = "open".equals(accessGiven);

    if (open && protocol != 2) {
      throw new Refused("\"access\": \"open\" is for protocol 2 only, where every player's key is proved in handshake A");
    }

    String accessFolder = path(given.get("accessFolder"), "accessFolder", false);
    String banList = path(given.get("banList"), "banList", false);

    // A version 2 relay that approves players (CRYPTO.md section 6) needs its store: with none to ask, it could take nobody. An open one
    // has no store, and a ban list only it reads
    if (protocol == 2 && !open && accessFolder.isEmpty()) {
      throw new Refused("accessFolder is needed for protocol 2 with \"access\": \"approved\", which takes approved players only: the "
          + "deploy makes it (deploy/README.md)");
    }

    // Settings written for approval before 2026-12-02 have an access store and no "access": they're refused, saying what changed, rather
    // than started open or closed by a guess
    String changed = accessNamed ? "" : " (a version 2 relay is open unless its settings say \"access\": \"approved\", and approved is "
        + "legacy: deploy/README.md)";

    if (open && !accessFolder.isEmpty()) {
      throw new Refused("accessFolder is for \"access\": \"approved\"; an open relay has no access store" + changed);
    }

    if (!open && !banList.isEmpty()) {
      throw new Refused("banList is for \"access\": \"open\"; a relay that approves players takes them back through the access store");
    }

    // An open relay names a key that trips a cap by its alias, made with this secret: with none, it couldn't say who to ban
    byte[] aliasKey = given.containsKey("aliasKey") ? passKey(given.get("aliasKey"), "aliasKey") : null;

    if (open && aliasKey == null) {
      throw new Refused("aliasKey is needed with \"access\": \"open\": 32 random bytes made on the machine (openssl rand -hex 32)"
          + changed);
    }

    if (!open && aliasKey != null) {
      throw new Refused("aliasKey is for \"access\": \"open\" only");
    }

    // A secret of its own: the pass key goes to the list's machine too (list.relays), so an alias made with it could be made there
    if (aliasKey != null && MessageDigest.isEqual(aliasKey, ownKey)) {
      throw new Refused("aliasKey must be a secret of its own, not the passKey: make it with openssl rand -hex 32");
    }

    // The password travels only inside a version 2 session, sealed (CRYPTO.md); version 1 has none to carry it
    if (protocol != 2 && given.containsKey("password")) {
      throw new Refused("password is for protocol 2 only, where the game sends it sealed inside its handshake-A session");
    }

    Password password = given.containsKey("password") ? password(given.get("password")) : null;
    ListSettings list = given.containsKey("list") ? parseList(given.get("list"), ownRegion, ownKey, keys, password != null) : null;
    return new Settings(ownRegion, ownKey, relayAddress, controlPort, relayPorts, logFile, protocol, keys, open, accessFolder, banList,
        aliasKey, password, list);
  }

  // The settings from a file. At most MOST_SETTINGS_BYTES are read, so a file that's far too big is never read whole.
  public static Settings read(Path file) throws Refused, IOException {
    try (InputStream in = Files.newInputStream(file)) {
      return parse(in.readNBytes(MOST_SETTINGS_BYTES + 1));
    }
  }
}
