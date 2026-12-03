package avpx.v2;

import static avpx.testing.Tests.ok;
import static avpx.testing.Tests.same;
import static avpx.testing.Tests.test;

import avpx.crypto.Pbkdf2;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

// The tests of PasswordChecks.java: guesses checked on the checks' own thread, the verdicts taken back at the relay's turn, at most
// MOST_WAITING at once, and the guess the relay hands over never kept. Written 2026-12-02 by Melanikus for AVPx Dedicated Server.
// The tests use 1,000 rounds, so they're quick; a relay's are 100,000 or more (Settings.java).
public final class PasswordChecksTest {
  private PasswordChecksTest() {
  }

  private static final int ROUNDS = 1000;
  private static final long PATIENCE_MILLISECONDS = 10000;

  private static final byte[] SALT = HexFormat.of().parseHex("00112233445566778899aabbccddeeff");
  private static final String PASSWORD = "twelve chars plus";

  // Every verdict, waiting up to PATIENCE_MILLISECONDS for this many
  private static List<PasswordChecks.Verdict> verdicts(PasswordChecks checks, int count) throws InterruptedException {
    List<PasswordChecks.Verdict> got = new ArrayList<>();
    long until = System.currentTimeMillis() + PATIENCE_MILLISECONDS;

    while (got.size() < count && System.currentTimeMillis() < until) {
      got.addAll(checks.take());
      Thread.sleep(5);
    }

    return got;
  }

  private static PasswordChecks checks() {
    return new PasswordChecks(SALT, ROUNDS, Pbkdf2.derive(PASSWORD.toCharArray(), SALT, ROUNDS));
  }

  public static void register() {
    test("a guess is checked on the checks' thread: the right one is right, a wrong one wrong, each named by its session", () -> {
      PasswordChecks checks = checks();
      checks.start();

      try {
        ok(checks.ask("aa", PASSWORD.toCharArray()), "the right one is taken");
        ok(checks.ask("bb", "twelve chars plut".toCharArray()), "a wrong one is taken");
        List<PasswordChecks.Verdict> got = verdicts(checks, 2);

        same(got.size(), 2, "two verdicts");
        same(got.contains(new PasswordChecks.Verdict("aa", true)), true, "aa: right");
        same(got.contains(new PasswordChecks.Verdict("bb", false)), true, "bb: wrong");
        same(checks.take().size(), 0, "each verdict is taken once");
      } finally {
        checks.stop();
      }
    });

    test("the guess the relay hands over is wiped once taken: the checks keep a copy of their own, and wipe that too", () -> {
      PasswordChecks checks = checks();
      checks.start();

      try {
        char[] guess = PASSWORD.toCharArray();
        ok(checks.ask("aa", guess), "taken");

        for (char c : guess) {
          same((int) c, 0, "the relay's copy, all zeros");
        }

        same(verdicts(checks, 1).get(0).right(), true, "and it was still checked as typed");
      } finally {
        checks.stop();
      }
    });

    test("at most MOST_WAITING guesses wait at once: one more is refused, and taken again once the thread has room (no thread: none run)",
        () -> {
          PasswordChecks checks = checks();

          // Not started: nothing is worked through, so the queue fills
          for (int i = 0; i < PasswordChecks.MOST_WAITING; i++) {
            ok(checks.ask("s" + i, PASSWORD.toCharArray()), "guess " + i + " waits");
          }

          same(checks.waiting(), PasswordChecks.MOST_WAITING, "all waiting");
          ok(!checks.ask("over", PASSWORD.toCharArray()), "one more is refused");

          checks.start();

          try {
            same(verdicts(checks, PasswordChecks.MOST_WAITING).size(), PasswordChecks.MOST_WAITING, "every waiting one is checked");
            ok(checks.ask("again", PASSWORD.toCharArray()), "and there's room again");
          } finally {
            checks.stop();
          }
        });

    test("stopped, the checks' thread ends, and a guess after that is refused (one before it is taken)", () -> {
      PasswordChecks checks = checks();
      checks.start();
      ok(checks.ask("before", PASSWORD.toCharArray()), "taken while running");
      checks.stop();

      ok(!checks.ask("late", PASSWORD.toCharArray()), "refused once stopped");
    });
  }
}
