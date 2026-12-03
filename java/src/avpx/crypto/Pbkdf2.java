package avpx.crypto;

import java.security.GeneralSecurityException;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

// PBKDF2 with HMAC-SHA-256 (RFC 8018 section 5.2), through Java SE's own SecretKeyFactory: how a relay's optional password is kept and
// checked (CRYPTO.md section 7). Written 2026-12-02 by Melanikus for AVPx
// Dedicated Server.
//
// What it's for: a relay that asks for a password keeps only a random salt, a round count and this function's answer, never the password
// (settings.json, "password"). A guess is checked by working the answer out again and comparing (in the same time, CODING-STANDARD rule 11).
// The rounds make every guess cost the same large piece of work, on the relay and on anyone who stole the settings file alike.
//
// Why Java's own: it is java.base (CODING-STANDARD rule 2), and RFC 7914's vectors pin it (Pbkdf2Test). Java turns the password's
// characters into bytes as UTF-8 first; a relay's password is printable ASCII only (RelayPassword.java), where UTF-8 is one byte a
// character, so the game, the tool and this all hash the same bytes.
public final class Pbkdf2 {
  private Pbkdf2() {
  }

  // What it gives: HMAC-SHA-256's own length, one PBKDF2 block, 32 bytes
  public static final int HASH_BYTES = 32;

  private static final String NAME = "PBKDF2WithHmacSHA256";

  // The answer for this password, salt and round count. The copy of the password the key spec takes is wiped before this returns; the
  // caller wipes its own.
  public static byte[] derive(char[] password, byte[] salt, int iterations) {
    PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, HASH_BYTES * 8);

    try {
      SecretKey key = SecretKeyFactory.getInstance(NAME).generateSecret(spec);
      return key.getEncoded();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("PBKDF2 with HMAC-SHA-256 isn't working in this Java", e);
    } finally {
      spec.clearPassword();
    }
  }
}
