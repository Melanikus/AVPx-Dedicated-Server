package avpx.v2;

import java.util.HexFormat;

// A relay's optional password (a server for friends only; CRYPTO.md
// section 7): what a password may be, and the settings object the operator's tool prints. Written 2026-12-02 by Melanikus for AVPx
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
  // The tool's rounds: about half a second of one core on a relay's machine. Settings.java takes 100,000 to 10,000,000
  public static final int ITERATIONS = 600_000;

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

  // A PASSWORD message's guess (PROTOCOL.md section 2, type 16, sealed only), as characters; null when the message isn't one.
  // RED: a stand-in that reads none.
  public static char[] guessOf(byte[] message) {
    return null;
  }

  // What the tool prints for settings.json: the field Settings.java reads, the hex in small letters
  public static String settingsObject(byte[] salt, int iterations, byte[] hash) {
    HexFormat hex = HexFormat.of();

    return "\"password\": {\n  \"salt\": \"" + hex.formatHex(salt) + "\",\n  \"iterations\": " + iterations + ",\n  \"hash\": \""
        + hex.formatHex(hash) + "\"\n}";
  }
}
