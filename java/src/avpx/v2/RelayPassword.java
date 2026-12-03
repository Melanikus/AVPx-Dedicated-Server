package avpx.v2;

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;

// A relay's optional password (a server for friends only; CRYPTO.md
// section 7): what a password may be, and the settings object the operator's tool prints. Written 2026-12-02 for AVPx
// Dedicated Server.
//
// WHAT A PASSWORD MAY BE: 12 to 52 printable ASCII characters (32 to 126: letters, digits, signs and the space).
// - At least 12: a relay limits how often anyone may guess, but over a day that is still tens of thousands of guesses from many
//   addresses, and the password is the only wall a friends-only server has. A short one would fall.
// - At most 52: the game sends it in one control message, in bytes 8 to 59 of its 64 (PROTOCOL.md section 2, type 16).
// - Printable ASCII only: one byte a character, so the game, the operator's tool and the relay can never turn it into different bytes
//   (Pbkdf2.java hashes UTF-8, which is the same thing for ASCII), and nothing in it is invisible or ends a line.
public final class RelayPassword {
  private RelayPassword() {
  }

  public static final int LEAST_CHARACTERS = 12;
  public static final int MOST_CHARACTERS = 52;
  // The salt: 16 random bytes, new for each password, so the same password on two relays hashes to two different things (written once, in
  // Settings.java, which checks it: CODING-STANDARD rule 9)
  public static final int SALT_BYTES = avpx.Settings.PASSWORD_SALT_BYTES;
  // The tool's rounds: the most Settings.java takes (it says why), written once there (CODING-STANDARD rule 9)
  public static final int ITERATIONS = avpx.Settings.MOST_PASSWORD_ITERATIONS;

  private static final char FIRST_PRINTABLE = 32;
  private static final char LAST_PRINTABLE = 126;

  // Why this can't be a relay's password, in plain words; null when it can
  public static String whyRefused(char[] password) {
    if (password.length < LEAST_CHARACTERS) {
      return "a relay's password needs at least " + LEAST_CHARACTERS + " characters: it's the only wall a friends-only server has";
    }

    if (password.length > MOST_CHARACTERS) {
      return "a relay's password can have at most " + MOST_CHARACTERS + " characters: the game sends it in one message";
    }

    for (char c : password) {
      if (c < FIRST_PRINTABLE || c > LAST_PRINTABLE) {
        return "a relay's password can hold only printable ASCII: letters, digits, signs and spaces";
      }
    }

    return null;
  }

  // Where the guess sits in a PASSWORD message: bytes 8 to 59, after the 8-byte head (magic, version, type, two zeros) and before the
  // 4 bytes of padding (PROTOCOL.md section 2)
  private static final int GUESS_AT = 8;
  private static final int PADDING_AT = GUESS_AT + MOST_CHARACTERS;
  private static final byte[] MAGIC = {0x41, 0x56, 0x50, 0x52};

  // A PASSWORD message's guess (PROTOCOL.md section 2, type 16, sealed only), as characters; null when the message isn't one: exactly
  // 64 bytes, AVPR, version 1, type 16, bytes 6 and 7 zero, then from byte 8 one to 52 printable ASCII characters and only zeros after
  // them, to the end. A message that isn't one is dropped and counted, as any other (CRYPTO.md section 16). A guess shorter than 12 can't
  // be right (no relay's password is), but it is read and checked like any other, so how a guess is answered says nothing about it.
  public static char[] guessOf(byte[] message) {
    if (message == null || message.length != avpx.relay.Protocol.MESSAGE_BYTES) {
      return null;
    }

    for (int i = 0; i < MAGIC.length; i++) {
      if (message[i] != MAGIC[i]) {
        return null;
      }
    }

    if (message[4] != avpx.relay.Protocol.VERSION || (message[5] & 0xff) != avpx.relay.Protocol.Type.PASSWORD || message[6] != 0
        || message[7] != 0) {
      return null;
    }

    // The characters, up to the first zero; every byte from there to the end must be zero
    int length = 0;

    while (GUESS_AT + length < PADDING_AT && message[GUESS_AT + length] != 0) {
      length++;
    }

    for (int i = GUESS_AT + length; i < message.length; i++) {
      if (message[i] != 0) {
        return null;
      }
    }

    if (length == 0) {
      return null;
    }

    char[] guess = new char[length];

    for (int i = 0; i < length; i++) {
      int b = message[GUESS_AT + i] & 0xff;

      if (b < FIRST_PRINTABLE || b > LAST_PRINTABLE) {
        java.util.Arrays.fill(guess, (char) 0);
        return null;
      }

      guess[i] = (char) b;
    }

    return guess;
  }

  // The PASSWORD message (PROTOCOL.md section 2, type 16) a game sends, sealed, to give this password: AVPR, version 1, type 16, 0, 0,
  // the password from byte 8, zeros to the end. The password must be 1 to 52 printable ASCII characters, what guessOf reads.
  public static byte[] message(char[] password) {
    if (password.length == 0 || password.length > MOST_CHARACTERS) {
      throw new IllegalArgumentException("RelayPassword.message: 1 to " + MOST_CHARACTERS + " characters");
    }

    byte[] m = new byte[avpx.relay.Protocol.MESSAGE_BYTES];
    System.arraycopy(MAGIC, 0, m, 0, MAGIC.length);
    m[4] = avpx.relay.Protocol.VERSION;
    m[5] = (byte) avpx.relay.Protocol.Type.PASSWORD;

    for (int i = 0; i < password.length; i++) {
      char c = password[i];

      if (c < FIRST_PRINTABLE || c > LAST_PRINTABLE) {
        Arrays.fill(m, (byte) 0);
        throw new IllegalArgumentException("RelayPassword.message: printable ASCII only");
      }

      m[GUESS_AT + i] = (byte) c;
    }

    return m;
  }

  // Whether typed is the password whose salt, rounds and hash a relay's settings hold (Settings.password): worked out as the relay works
  // a guess out (Pbkdf2), and compared in the same time whatever they hold. What PBKDF2 gave is wiped; typed is the caller's to wipe.
  public static boolean isRight(char[] typed, byte[] salt, int iterations, byte[] hash) {
    byte[] made = avpx.crypto.Pbkdf2.derive(typed, salt, iterations);

    try {
      return MessageDigest.isEqual(made, hash);
    } finally {
      Arrays.fill(made, (byte) 0);
    }
  }

  // Whether two typings of a password are the same (the tool asks twice): compared in the same time whatever they hold (CODING-STANDARD
  // rule 11), every character whole: its two bytes, so two characters a byte would make one (a 't' and one 256 further on) differ
  public static boolean sameTyping(char[] a, char[] b) {
    byte[] x = charBytes(a);
    byte[] y = charBytes(b);
    boolean same = MessageDigest.isEqual(x, y);
    Arrays.fill(x, (byte) 0);
    Arrays.fill(y, (byte) 0);
    return same;
  }

  // Each character as its two bytes, the high one first
  private static byte[] charBytes(char[] typed) {
    byte[] out = new byte[2 * typed.length];

    for (int i = 0; i < typed.length; i++) {
      out[2 * i] = (byte) (typed[i] >> 8);
      out[2 * i + 1] = (byte) typed[i];
    }

    return out;
  }

  // What the tool prints for settings.json: the field Settings.java reads, the hex in small letters
  public static String settingsObject(byte[] salt, int iterations, byte[] hash) {
    HexFormat hex = HexFormat.of();

    return "\"password\": {\n  \"salt\": \"" + hex.formatHex(salt) + "\",\n  \"iterations\": " + iterations + ",\n  \"hash\": \""
        + hex.formatHex(hash) + "\"\n}";
  }
}
