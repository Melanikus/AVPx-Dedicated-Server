package avpx.v2;

import static avpx.testing.Tests.ok;
import static avpx.testing.Tests.same;
import static avpx.testing.Tests.test;

import avpx.crypto.Pbkdf2;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

// The tests of PasswordChecks.java: guesses checked on the checks' own thread, the verdicts taken back at the relay's turn, at most
// MOST_WAITING at once, and the guess the relay hands over never kept. Written 2026-12-02 for AVPx Dedicated Server.
// The tests use 1,000 rounds, so they're quick; a relay's are 100,000 or more (Settings.java).
public final class PasswordChecksTest {
  private PasswordChecksTest() {
  }

  private static final int ROUNDS = 1000;
  private static final long PATIENCE_MILLISECONDS = 10000;

  private static final byte[] SALT = HexFormat.of().parseHex("00112233445566778899aabbccddeeff");
  // The tests' password, made when they run (letters and digits, 4 more than the fewest a relay takes, RelayPassword.LEAST_CHARACTERS), so
  // no password is written in the source
  private static final SecureRandom RANDOM = new SecureRandom();
  private static final String PASSWORD = madePassword(RelayPassword.LEAST_CHARACTERS + 4);

  private static String madePassword(int length) {
    String letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    StringBuilder made = new StringBuilder(length);

    for (int i = 0; i < length; i++) {
      made.append(letters.charAt(RANDOM.nextInt(letters.length())));
    }

    return made.toString();
  }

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
      checks.start(line -> { }, () -> { });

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
      checks.start(line -> { }, () -> { });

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

          checks.start(line -> { }, () -> { });

          try {
            same(verdicts(checks, PasswordChecks.MOST_WAITING).size(), PasswordChecks.MOST_WAITING, "every waiting one is checked");
            ok(checks.ask("again", PASSWORD.toCharArray()), "and there's room again");
          } finally {
            checks.stop();
          }
        });

    // The smallest machine a relay has been measured on (one virtual core, 512 MB, 2026-12-03, at the most rounds the tool makes, 600,000):
    // four checks in a row after ONE start took 3,563, 2,392, 955 and 1,093 ms: the first two cold (Java hadn't warmed to the work yet),
    // then about 1.1 s each. A session must hold a game within the relay's gameWithinMilliseconds (15 s) of its handshake, so right after a
    // start, the last guess of a full queue (behind the first cold check, which is being worked, and the second, which waits first) must hear
    // its verdict with time to spare: here, with at least 40% of those 15 s left.
    test("a full queue at the most rounds hears its last verdict with time to spare on the smallest machine measured", () -> {
      long firstColdMilliseconds = 3563;
      long secondColdMilliseconds = 2392;
      long warmMilliseconds = 1100;
      long worst = firstColdMilliseconds + secondColdMilliseconds + (PasswordChecks.MOST_WAITING - 1) * warmMilliseconds;
      long room = new SealedRelay.Limits().gameWithinMilliseconds;
      ok(worst <= room * 6 / 10, "the last of " + PasswordChecks.MOST_WAITING + " waiting hears in " + worst + " ms, against " + room
          + " ms to hold a game");
    });

    // On that same machine a warm check takes about 1.1 s of its one core. Everyone's guesses together (SealedRelay.Limits'
    // everyoneGuessRate) are what keep the checks from taking the core, which also carries every game's traffic: at the rate allowed, the
    // checks must take half of the core or less, as SealedRelay.Limits says, so guessing alone can never starve the games. (Modified
    // 2026-12-03: the bar was the whole core, which a rate of 0.9 would have passed.)
    test("everyone's guesses at the rate allowed keep the checks to half of the core or less on the smallest machine measured", () -> {
      double warmSeconds = 1.1;
      double rate = new SealedRelay.Limits().everyoneGuessRate;
      double share = rate * warmSeconds;
      ok(share <= 0.5, "guesses at " + rate + " a second take " + Math.round(share * 100) + "% of the core, and half is the most");
    });

    test("a check that throws (nothing Settings takes can make one) writes Fatal's line, never the guess, and tells the server; the "
        + "guesses still waiting are let go, and a guess after that is refused", () -> {
      // 0 rounds: PBKDF2 throws
      PasswordChecks broken = new PasswordChecks(SALT, 0, Pbkdf2.derive(PASSWORD.toCharArray(), SALT, ROUNDS));
      List<String> lines = Collections.synchronizedList(new ArrayList<>());
      CountDownLatch told = new CountDownLatch(1);
      ok(broken.ask("first", PASSWORD.toCharArray()), "a guess waits");
      ok(broken.ask("second", PASSWORD.toCharArray()), "and another");
      broken.start(lines::add, told::countDown);

      try {
        ok(told.await(PATIENCE_MILLISECONDS, TimeUnit.MILLISECONDS), "the server is told");
        same(lines.size(), 1, "one line");
        ok(lines.get(0).startsWith("password: stopped by an error nobody expected"), "Fatal's line: " + lines.get(0));
        ok(!lines.get(0).contains(PASSWORD), "and the guess isn't in it");
        same(broken.take().size(), 0, "no verdict");
        same(broken.waiting(), 0, "the guess that was still waiting is let go (and wiped)");
        ok(!broken.ask("late", PASSWORD.toCharArray()), "a guess after that is refused");
      } finally {
        broken.stop();
      }
    });

    test("stopped, the checks' thread ends, and a guess after that is refused (one before it is taken)", () -> {
      PasswordChecks checks = checks();
      checks.start(line -> { }, () -> { });
      ok(checks.ask("before", PASSWORD.toCharArray()), "taken while running");
      checks.stop();

      ok(!checks.ask("late", PASSWORD.toCharArray()), "refused once stopped");
    });
  }
}
