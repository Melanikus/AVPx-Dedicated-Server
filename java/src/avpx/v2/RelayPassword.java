package avpx.v2;

// A relay's optional password (a server for friends only; CRYPTO.md
// section 7): what a password may be, and the settings object the operator's tool prints. Written 2026-12-02 by Melanikus for AVPx
// Dedicated Server.
//
// RED: stand-ins that accept everything and print nothing, so RelayPasswordTest fails first.
public final class RelayPassword {
  private RelayPassword() {
  }

  public static final int LEAST_CHARACTERS = 12;
  public static final int MOST_CHARACTERS = 52;
  public static final int SALT_BYTES = 16;
  public static final int ITERATIONS = 600_000;

  public static String whyRefused(char[] password) {
    return null;
  }

  public static String settingsObject(byte[] salt, int iterations, byte[] hash) {
    return "";
  }
}
