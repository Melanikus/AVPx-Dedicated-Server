package avpx.access;

import avpx.Fatal;
import avpx.v2.Alias;
import avpx.v2.OpenApprovals;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.regex.Pattern;

// AN OPEN RELAY'S BAN LIST: the players' keys this server refuses. Written 2026-12-02 by Melanikus for AVPx Dedicated Server. An open
// relay takes anyone, and each player still proves their own key in handshake A, so a key can be banned.
//
// THE FILE is plain text the operator keeps (deploy/banned.txt is the one to start from, and explains itself at its top):
//
//   # anything after a # is a comment, for the operator: who, when and why. The server never reads it.
//   3f2a...(96 hex digits in small letters)   # who, when, why
//
// One key a line: the player's whole id, 96 hex digits in small letters (Identity.idHex, the SHA-384 of their two public keys), never the
// 32-digit fingerprint the game shows (a machine compares the whole hash, CRYPTO.md section 8); or the key's alias on this server, as the
// log names a key that tripped a cap ("alias-" and 32 hex digits, v2/Alias.java). Blank lines and comment lines are fine.
//
// IT IS READ AS HOSTILE INPUT (AVP Tao 3), however trusted the person who wrote it:
// - at most 1 MB and 10,000 keys; a file over either is not taken at all, and the last good list is kept, with the reason in the log;
// - a line that isn't a key and an optional comment is named in the log by its number (never its text, which could hold anything) and
//   skipped, and the rest of the file is taken; at most 20 such lines are named, then how many more;
// - a comment is skipped whole, whatever it holds, and never written anywhere;
// - the file must be a plain file (not a link, a folder or a pipe), in a folder that is this server's own user's with rights for nobody
//   else (0700), and itself this server's own user's with rights for nobody else: the access store's rules (AccessStore.readTrusted), so
//   nobody but the server's user and root can change who is banned. On a deployed machine that's /var/lib/avpx (deploy/README.md).
//
// WHEN IT IS READ: once as the server starts, when it must be there and good, or the server doesn't start (so a ban list that was meant
// is never quietly missing); then about once a second, on a thread of its own, only when the file has changed. After the start, a file
// that's gone, can't be read, or is over a bound keeps the LAST GOOD LIST, so a mistake never lets every banned key back in at once. To
// take every ban away, leave the file with no keys.
//
// WHAT A BAN DOES (OpenApprovals.java): the key's handshake A is refused (refusal 22), and a key newly banned has its sessions, games and
// ports ended at the relay's next turn.
//
// A READ THAT HANGS would leave a new ban never taken: the file swapped for a named pipe at just the wrong moment (opening one waits for
// ever), or a disk that has stopped. So, as for the access store, a watch on a second thread stops the server if a read hasn't finished in
// 60 s, for systemd to start it again; a pipe is then refused before it's opened.
public final class BanList {
  public static final int MOST_KEYS = 10_000;
  public static final int MOST_BYTES = 1024 * 1024;
  public static final int MOST_LINES_NAMED = 20;
  public static final long TURN_MILLISECONDS = 1000;
  private static final Pattern ID = Pattern.compile("[0-9a-f]{96}");
  private static final String FOLDER_MODE = "rwx------";
  private static final String GONE = "gone";
  private static final String UNREADABLE = "unreadable";

  // A file that can't be used as the server starts, with the reason, which never holds anything from the file
  public static final class Refused extends Exception {
    private static final long serialVersionUID = 1L;

    Refused(String words) {
      super("ban list: " + words);
    }
  }

  // What reading the file's bytes gave: the keys, and the lines skipped, named; or, in refused, why none of it was taken
  record Read(Set<String> ids, List<String> skipped, String refused) {
  }

  // The file's bytes, read as the top of this file says. Never throws.
  static Read parse(byte[] bytes) {
    if (bytes.length > MOST_BYTES) {
      return new Read(Set.of(), List.of(), "the file is over " + MOST_BYTES + " bytes");
    }

    // One character for each byte, so a byte that isn't ASCII stays one character the key's pattern refuses
    String text = new String(bytes, StandardCharsets.ISO_8859_1);
    Set<String> ids = new LinkedHashSet<>();
    List<String> skipped = new ArrayList<>();
    int bad = 0;
    int number = 0;
    int start = 0;

    while (start <= text.length()) {
      int end = text.indexOf('\n', start);

      if (end < 0) {
        end = text.length();
      }

      number++;
      String line = text.substring(start, end);
      start = end + 1;
      int hash = line.indexOf('#');
      String key = (hash >= 0 ? line.substring(0, hash) : line).strip();

      if (key.isEmpty()) {
        continue;
      }

      if (!ID.matcher(key).matches() && !Alias.isAlias(key)) {
        if (++bad <= MOST_LINES_NAMED) {
          skipped.add("line " + number + " skipped: not a key of 96 hex digits in small letters, nor an alias from the log, then an "
              + "optional # comment");
        }

        continue;
      }

      ids.add(key);

      if (ids.size() > MOST_KEYS) {
        return new Read(Set.of(), List.of(), "the file has more than " + MOST_KEYS + " keys");
      }
    }

    if (bad > MOST_LINES_NAMED) {
      skipped.add("and " + (bad - MOST_LINES_NAMED) + " more lines skipped");
    }

    return new Read(Set.copyOf(ids), List.copyOf(skipped), null);
  }

  private final Path file;
  private final String user;
  private final OpenApprovals approvals;
  // What the last look saw (AccessStore.what, or GONE or UNREADABLE), "" before the first; whether the list in use is that file's; and
  // how many keys the list in use has. Only one thread looks at a time: open's, then start's.
  private String lastWhat = "";
  private boolean lastTaken;
  private int keysNow;
  private ScheduledExecutorService runner;
  private volatile boolean inTurn;
  private volatile long turnStartedAt;
  private volatile boolean stopped;
  private final AtomicBoolean told = new AtomicBoolean();

  private BanList(Path file, String user, OpenApprovals approvals) {
    this.file = file;
    this.user = user;
    this.approvals = approvals;
  }

  // The ban list in file, read now, its keys handed to approvals, and what it skipped written to log. Refused if its folder isn't this
  // server's own and 0700, or the file isn't there, isn't one the server may read, or is over a bound: the server then doesn't start.
  public static BanList open(Path file, OpenApprovals approvals, Consumer<String> log) throws Refused {
    Path folder = file.toAbsolutePath().getParent();

    if (folder == null) {
      throw new Refused("the file must be in a folder of its own, this server's user's (0700)");
    }

    String user;

    try {
      String problem = folderProblem(folder, null);

      if (problem != null) {
        throw new Refused(problem);
      }

      user = AccessStore.processUser(folder);
      problem = folderProblem(folder, user);

      if (problem != null) {
        throw new Refused(problem);
      }
    } catch (IOException e) {
      throw new Refused("its folder could not be looked at or written in, so it isn't the server's own (" + e.getClass().getSimpleName()
          + ")");
    }

    BanList list = new BanList(file, user, approvals);
    Turn first = list.turn();

    if (!first.taken()) {
      throw new Refused(first.why());
    }

    for (String line : first.lines()) {
      log.accept("ban list: " + line);
    }

    return list;
  }

  // What's wrong with the ban list's folder, or null if nothing: it must be a folder (not a link to one), and where the file system has
  // owners, this server's own user's with rights for nobody else (0700). With user null, only that it's a folder.
  private static String folderProblem(Path folder, String user) throws IOException {
    BasicFileAttributes a;

    try {
      a = AccessStore.look(folder);
    } catch (NoSuchFileException e) {
      a = null;
    }

    if (a == null || !a.isDirectory()) {
      return "its folder isn't a folder, or isn't there (on a deployed machine it is /var/lib/avpx, which systemd makes)";
    }

    if (user != null && a instanceof PosixFileAttributes p
        && (!p.owner().getName().equals(user) || !PosixFilePermissions.toString(p.permissions()).equals(FOLDER_MODE))) {
      return "its folder must be this server's own user's, with rights for nobody else (0700)";
    }

    return null;
  }

  // What one look at the file gave: taken, true when the list in use is the file now there (read now, or unchanged since); why it isn't,
  // or null; and the lines to log
  record Turn(boolean taken, String why, List<String> lines) {
  }

  // One look at the file: read again only if it has changed since the last look. A file that's gone, can't be read or is over a bound
  // keeps the last good list, and says so once for each change. The relay never waits for this: the keys are handed over whole.
  Turn turn() {
    BasicFileAttributes a;

    try {
      a = AccessStore.look(file);
    } catch (NoSuchFileException e) {
      return notTaken(GONE, "the file isn't there");
    } catch (IOException e) {
      return notTaken(UNREADABLE, "the file could not be looked at (" + e.getClass().getSimpleName() + ")");
    }

    String what = AccessStore.what(a);

    if (what.equals(lastWhat)) {
      return new Turn(lastTaken, null, List.of());
    }

    AccessStore.Looked looked;

    try {
      looked = AccessStore.readTrusted(file, user, MOST_BYTES);
    } catch (NoSuchFileException e) {
      return notTaken(GONE, "the file isn't there");
    } catch (IOException e) {
      return notTaken(UNREADABLE, "the file could not be looked at (" + e.getClass().getSimpleName() + ")");
    }

    if (looked.bytes() == null) {
      return notTaken(looked.what(), "the file isn't one the server may read: a plain file of at most " + MOST_BYTES + " bytes, this "
          + "server's own user's, with rights for nobody else (0600), not changed while it was read");
    }

    Read read = parse(looked.bytes());

    if (read.refused() != null) {
      return notTaken(looked.what(), read.refused());
    }

    lastWhat = looked.what();
    lastTaken = true;
    keysNow = read.ids().size();
    approvals.banned(read.ids());
    List<String> lines = new ArrayList<>();
    lines.add("read, " + keysNow + " keys banned");
    lines.addAll(read.skipped());
    return new Turn(true, null, List.copyOf(lines));
  }

  // The file changed into one that can't be taken: the last good list stays, and it is said once, until the file changes again
  private Turn notTaken(String what, String why) {
    boolean sayIt = !what.equals(lastWhat);
    lastWhat = what;
    lastTaken = false;
    return new Turn(false, why, sayIt ? List.of(why + "; the last good list, of " + keysNow + " keys, is kept") : List.of());
  }

  // The looks, about once a second on a thread of its own, from now until stopTurns. A look that throws (Fatal.java), or hasn't finished
  // in 60 s (a watch on a second thread), stops the list: it says why in log, and whenFailed is told, once (Main then stops the server,
  // for systemd to start it again). The bans already taken stay taken.
  public synchronized void start(Consumer<String> log, Runnable whenFailed) {
    start(log, whenFailed, this::turn, AccessStore.STUCK_MILLISECONDS);
  }

  // The same, with the look and the time a look may take given: start's own are turn and 60 s. A test gives a look that throws, or one
  // that hangs and a time it can wait out, to see the list stop and tell once.
  synchronized void start(Consumer<String> log, Runnable whenFailed, Supplier<Turn> look, long stuckMilliseconds) {
    if (runner != null) {
      throw new IllegalStateException("BanList.start: once only");
    }

    runner = Executors.newScheduledThreadPool(2, task -> {
      Thread t = new Thread(task, "ban-list");
      t.setDaemon(true);
      return t;
    });

    // With a fixed delay: the next look is only planned once this one has ended, so a look that hangs never has others piled up behind it
    runner.scheduleWithFixedDelay(() -> {
      if (stopped) {
        return;
      }

      boolean wentAsExpected = Fatal.turn("ban list", () -> {
        turnStartedAt = System.nanoTime();
        inTurn = true;

        try {
          for (String line : (look == null ? null : turn()).lines()) {
            log.accept("ban list: " + line);
          }
        } finally {
          inTurn = false;
        }
      }, log);

      if (!wentAsExpected) {
        stop(log, whenFailed, null);
      }
    }, TURN_MILLISECONDS, TURN_MILLISECONDS, TimeUnit.MILLISECONDS);

    runner.scheduleAtFixedRate(() -> {
      if (!stopped && stuck(inTurn, turnStartedAt, System.nanoTime(), AccessStore.STUCK_MILLISECONDS)) {
        stop(log, whenFailed, "a read of the file hasn't finished in " + stuckMilliseconds + " ms (the file swapped for a named pipe, "
            + "or a disk that has stopped), so a new ban might never be taken");
      }
    }, TURN_MILLISECONDS, TURN_MILLISECONDS, TimeUnit.MILLISECONDS);
  }

  // Whether a look that started at startedAt is still going at nowNanos, more than mostMilliseconds on. System.nanoTime() never goes back,
  // unlike the clock, and is compared by difference, as it must be.
  static boolean stuck(boolean inTurn, long startedAt, long nowNanos, long mostMilliseconds) {
    return inTurn && nowNanos - startedAt > TimeUnit.MILLISECONDS.toNanos(mostMilliseconds);
  }

  // The looks stop, and whenFailed is told, once, after the line saying why (none when Fatal has written it)
  private void stop(Consumer<String> log, Runnable whenFailed, String words) {
    stopped = true;

    if (told.compareAndSet(false, true)) {
      if (words != null) {
        log.accept("ban list: " + words + "; the server stops, for systemd to start it again");
      }

      whenFailed.run();
    }
  }

  // The looks end: for the server's own stop
  public synchronized void stopTurns() {
    if (runner != null) {
      runner.shutdownNow();
    }
  }
}
