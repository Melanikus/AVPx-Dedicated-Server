package avpx.v2;

import java.util.List;

// A relay's password checks, on a thread of their own. Written 2026-12-02 by Melanikus for AVPx
// Dedicated Server.
//
// RED: a stand-in that takes nothing and answers nothing, so PasswordChecksTest fails first.
public final class PasswordChecks {
  // What came of one guess: the session that sent it, and whether it was the password
  public record Verdict(String session, boolean right) {
  }

  // At most this many guesses wait for the thread at once; one more is refused (CRYPTO.md section 17)
  public static final int MOST_WAITING = 8;

  public PasswordChecks(byte[] salt, int iterations, byte[] hash) {
  }

  public void start() {
  }

  public void stop() {
  }

  public boolean ask(String session, char[] guess) {
    return false;
  }

  public List<Verdict> take() {
    return List.of();
  }

  public int waiting() {
    return 0;
  }
}
