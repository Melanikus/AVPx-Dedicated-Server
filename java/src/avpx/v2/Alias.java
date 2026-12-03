package avpx.v2;

import avpx.crypto.Hkdf;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.regex.Pattern;

// A PLAYER'S ALIAS ON ONE SERVER: what the log may say about a key that tripped a cap, and what the ban list may name instead of the key.
// Written 2026-12-02 by Melanikus (Frost) for AVPx Dedicated Server. The owner, 2026-12-02 (RULINGS R-SRV-14): "A per-server alias".
//
// The alias is "alias-" and 32 hex digits: the first 16 bytes of HMAC-SHA-384, keyed with this server's own alias secret (settings.json's
// aliasKey, 32 random bytes made on the machine, never logged), of the player's whole id. So:
//   - on one server, one key always has the same alias: an operator who sees it in the log can ban it, and the ban holds;
//   - on two servers, with two secrets, the same key has two aliases that have nothing to do with each other: nobody holding two servers'
//     logs can tell it's the same player;
//   - the alias can't be turned back into the key, nor made for a key without the server's secret.
// The log names an alias only when a key trips a cap that a fair player doesn't (SealedRelay.tripped): nothing is written about a fair
// player at all.
public final class Alias {
  public static final int SECRET_BYTES = 32;
  public static final int ALIAS_BYTES = 16;
  public static final String PREFIX = "alias-";
  private static final byte[] LABEL = "AVPx alias 1|".getBytes(StandardCharsets.US_ASCII);
  private static final Pattern ALIAS = Pattern.compile(PREFIX + "[0-9a-f]{" + 2 * ALIAS_BYTES + "}");

  private final byte[] secret;

  // secret: this server's alias secret, 32 bytes (Settings.java checks it), copied
  public Alias(byte[] secret) {
    if (secret == null || secret.length != SECRET_BYTES) {
      throw new IllegalArgumentException("Alias: a secret of 32 bytes");
    }

    this.secret = secret.clone();
  }

  // The alias of a player's whole id (96 hex digits, Identity.idHex) on this server
  public String of(String id) {
    byte[] mac = Hkdf.hmac(secret, LABEL, id.getBytes(StandardCharsets.US_ASCII));
    return PREFIX + HexFormat.of().formatHex(Arrays.copyOf(mac, ALIAS_BYTES));
  }

  // Whether text is written as an alias is: "alias-" and 32 hex digits in small letters
  public static boolean isAlias(String text) {
    return text != null && ALIAS.matcher(text).matches();
  }
}
