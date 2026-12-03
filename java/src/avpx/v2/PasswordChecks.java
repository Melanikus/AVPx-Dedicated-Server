package avpx.v2;

import avpx.crypto.Pbkdf2;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.function.Consumer;

// A relay's password checks, on a thread of their own. Written 2026-12-02 by Melanikus for AVPx
// Dedicated Server.
//
// WHY A THREAD OF THEIR OWN: a check is PBKDF2 (Pbkdf2.java) at the relay's round count, 100,000 or more; at 600,000 that is about half a
// second of one core. The relay works every datagram on one thread, so a check there would hold every game's traffic for that long, and
// a stranger could freeze the relay just by guessing. So the relay hands each guess here (ask) and goes on at once; this class's one
// thread works through them in turn, and the relay takes the verdicts at its next turn (take), as it takes the access store's revokes
// (AccessStore). At most MOST_WAITING wait at once: one more is refused, and the relay ends that session, as for any refusal.
//
// WHAT IT KEEPS: the salt, the round count and the answer (settings.json's "password", never the password). Each guess is copied in and
// the relay's copy wiped at once; the copy here is wiped as soon as it's been worked, and so is what PBKDF2 gave for it. Right and wrong
// cost the same work (the same rounds), and the two answers are compared in the same time whatever they hold (CODING-STANDARD rule 11),
// so how long a check takes says nothing about how close a guess was.
//
// The relay's thread calls ask and take; this class's thread works. They share only the two queues, which are made for that.
public final class PasswordChecks {
  // What came of one guess: the session that sent it (its id, as the relay names sessions), and whether it was the password
  public record Verdict(String session, boolean right) {
  }

  // At most this many guesses wait for the thread at once; one more is refused (CRYPTO.md section 17). With the relay's limits on how
  // often anyone may guess, it also caps how much of a core the checks can take
  public static final int MOST_WAITING = 8;

  private record Guess(String session, char[] typed) {
  }

  private final byte[] salt;
  private final int iterations;
  private final byte[] hash;
  private final ArrayBlockingQueue<Guess> guesses = new ArrayBlockingQueue<>(MOST_WAITING);
  private final ConcurrentLinkedQueue<Verdict> verdicts = new ConcurrentLinkedQueue<>();
  private volatile boolean stopped;
  private Thread worker;

  // The relay's password, as settings.json keeps it (Settings.java has checked it)
  public PasswordChecks(byte[] salt, int iterations, byte[] hash) {
    this.salt = salt.clone();
    this.iterations = iterations;
    this.hash = hash.clone();
  }

  // The thread starts; until then guesses only wait. log: where a check that throws is written. whenFailed: told, once, if one does
  public synchronized void start(Consumer<String> log, Runnable whenFailed) {
    if (worker != null || stopped) {
      return;
    }

    worker = new Thread(this::work, "password");
    worker.setDaemon(true);
    worker.start();
  }

  // The thread ends (at the next guess, or at once while it waits for one); from now on every guess is refused
  public synchronized void stop() {
    stopped = true;

    if (worker != null) {
      worker.interrupt();
    }
  }

  // A guess from this session, to be checked: false when it can't be (too many waiting, or stopped). Either way the relay's copy of the
  // guess is wiped before this returns
  public boolean ask(String session, char[] guess) {
    char[] mine = guess.clone();
    Arrays.fill(guess, (char) 0);

    if (stopped || !guesses.offer(new Guess(session, mine))) {
      Arrays.fill(mine, (char) 0);
      return false;
    }

    return true;
  }

  // Every verdict since the last take, each once
  public List<Verdict> take() {
    List<Verdict> out = new ArrayList<>();

    for (Verdict v = verdicts.poll(); v != null; v = verdicts.poll()) {
      out.add(v);
    }

    return out;
  }

  // How many guesses wait now
  public int waiting() {
    return guesses.size();
  }

  private void work() {
    while (!stopped) {
      Guess guess;

      try {
        guess = guesses.take();
      } catch (InterruptedException e) {
        return;   // stop: nothing more is checked
      }

      byte[] made = null;

      try {
        made = Pbkdf2.derive(guess.typed(), salt, iterations);
        verdicts.add(new Verdict(guess.session(), MessageDigest.isEqual(made, hash)));
      } finally {
        Arrays.fill(guess.typed(), (char) 0);

        if (made != null) {
          Arrays.fill(made, (byte) 0);
        }
      }
    }
  }
}
