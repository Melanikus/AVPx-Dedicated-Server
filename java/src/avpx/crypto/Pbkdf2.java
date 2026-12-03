package avpx.crypto;

// PBKDF2 with HMAC-SHA-256 (RFC 8018 section 5.2), through Java SE's own SecretKeyFactory: how a relay's optional password is kept and
// checked (CRYPTO.md section 7). Written 2026-12-02 by Melanikus for AVPx
// Dedicated Server.
//
// RED: a stand-in that gives the wrong bytes, so Pbkdf2Test fails first.
public final class Pbkdf2 {
  private Pbkdf2() {
  }

  // What it gives: HMAC-SHA-256's own length, one PBKDF2 block, 32 bytes
  public static final int HASH_BYTES = 32;

  public static byte[] derive(char[] password, byte[] salt, int iterations) {
    return new byte[HASH_BYTES];
  }
}
