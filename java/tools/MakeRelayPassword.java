package avpx.tools;

import avpx.crypto.Pbkdf2;
import avpx.v2.RelayPassword;
import java.io.Console;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

// Makes what a relay keeps for its optional password (a server for friends only): a random salt, the round
// count and the PBKDF2-HMAC-SHA-256 answer (Pbkdf2.java), printed as settings.json's "password" field. Written 2026-12-02 by Melanikus
// for AVPx Dedicated Server.
//
//   java -cp /opt/avpx/current/avpx-smoke.jar avpx.tools.MakeRelayPassword      on a deployed machine: the smoke jar carries it
//   java -cp java/build/tools:java/build/server avpx.tools.MakeRelayPassword       (after build.sh; on Windows, ; in place of :)
//
// It asks for the password twice, on the terminal, without showing it. It never takes it from its command line: a command line can be read
// by anyone on the machine while it runs, and is kept in the shell's history. It writes no file, and the password itself is never printed
// or kept: only the salt, the rounds and the answer, which can't be turned back into it. Give the password to your friends some other way.
// A password must be 12 to 52 printable ASCII characters (RelayPassword.java says why); anything else is refused with the reason.
// Each run makes a new salt, so running it again with the same password prints a different object: either one works.
public final class MakeRelayPassword {
  private MakeRelayPassword() {
  }

  // The two typings are the same: compared in the same time whatever they hold (CODING-STANDARD rule 11), as bytes of ASCII
  private static boolean sameTyping(char[] a, char[] b) {
    byte[] x = new byte[a.length];
    byte[] y = new byte[b.length];

    for (int i = 0; i < a.length; i++) {
      x[i] = (byte) a[i];
    }

    for (int i = 0; i < b.length; i++) {
      y[i] = (byte) b[i];
    }

    boolean same = MessageDigest.isEqual(x, y);
    Arrays.fill(x, (byte) 0);
    Arrays.fill(y, (byte) 0);
    return same;
  }

  // The work, giving the exit status: 0 printed, 1 refused. Kept apart from main so the typed copies are wiped (the finally below) before
  // the program ends: System.exit doesn't run a finally
  private static int run(Console console) {
    char[] password = console.readPassword("The relay's password (not shown): ");
    char[] again = console.readPassword("The same again: ");

    try {
      if (password == null || again == null) {
        System.err.println("MakeRelayPassword: no password was typed; nothing was printed");
        return 1;
      }

      if (!sameTyping(password, again)) {
        System.err.println("MakeRelayPassword: the two typings differ; nothing was printed");
        return 1;
      }

      String why = RelayPassword.whyRefused(password);

      if (why != null) {
        System.err.println("MakeRelayPassword: " + why + "; nothing was printed");
        return 1;
      }

      byte[] salt = new byte[RelayPassword.SALT_BYTES];
      new SecureRandom().nextBytes(salt);
      byte[] hash = Pbkdf2.derive(password, salt, RelayPassword.ITERATIONS);

      System.out.println("For this relay's /etc/avpx/settings.json, beside \"protocol\": 2 (not the password: it can't be read back from this)");
      System.out.println(RelayPassword.settingsObject(salt, RelayPassword.ITERATIONS, hash));
      Arrays.fill(hash, (byte) 0);
      return 0;
    } finally {
      if (password != null) {
        Arrays.fill(password, (char) 0);
      }

      if (again != null) {
        Arrays.fill(again, (char) 0);
      }
    }
  }

  public static void main(String[] args) {
    Console console = System.console();

    if (console == null) {
      System.err.println("MakeRelayPassword: run it in a terminal, so the password can be typed without being shown; nothing was printed");
      System.exit(1);
    }

    System.exit(run(console));
  }
}
