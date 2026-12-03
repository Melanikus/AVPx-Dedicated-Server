package avpx.access;

import static avpx.testing.Tests.ok;
import static avpx.testing.Tests.same;
import static avpx.testing.Tests.test;
import static avpx.testing.Tests.throwsWith;

import avpx.v2.OpenApprovals;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

// The tests of BanList.java: an open relay's ban list, read as hostile input, bounded, and never let go of all at once by a mistake.
// Written 2026-12-02 by Melanikus for AVPx Dedicated Server.
public final class BanListTest {
  private BanListTest() {
  }

  private static final boolean POSIX = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
  private static final String FILE = "banned.txt";

  // Player number n's whole id (96 hex digits), different for every n
  private static String id(int n) {
    return String.format("%032x", n + 1L) + String.format("%064x", n + 7L);
  }

  private static BanList.Read parse(String text) {
    return BanList.parse(text.getBytes(StandardCharsets.ISO_8859_1));
  }

  private static Path folder() throws IOException {
    return Files.createTempDirectory("avpx-ban-list-test-");
  }

  private static void remove(Path folder) throws IOException {
    if (!Files.exists(folder, LinkOption.NOFOLLOW_LINKS)) {
      return;
    }

    try (Stream<Path> all = Files.walk(folder)) {
      for (Path p : all.sorted(Comparator.reverseOrder()).toList()) {
        Files.deleteIfExists(p);
      }
    }
  }

  // The file, as the operator leaves it: rights for its owner only, where the file system has them. Its time is set by hand, a second
  // apart each time, so every write is a change the next look sees, however fast the test runs.
  private static long writes;

  private static void write(Path file, String text) throws IOException {
    Files.writeString(file, text, StandardCharsets.ISO_8859_1);
    Files.setLastModifiedTime(file, FileTime.fromMillis(1_794_268_800_000L + 1000 * ++writes));

    if (POSIX) {
      Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
    }
  }

  private static String keys(int from, int count) {
    StringBuilder out = new StringBuilder();

    for (int n = from; n < from + count; n++) {
      out.append(id(n)).append('\n');
    }

    return out.toString();
  }

  public static void register() {
    test("the file: one key a line with an optional # comment; blank lines, comment lines and Windows line ends are fine; a key twice is "
        + "one key", () -> {
      BanList.Read read = parse("# The ban list\n\n" + id(1) + "\n" + id(2) + "   # banned 2026-12-02: flooding the list\r\n\t" + id(3)
          + "#no space before the comment\n" + id(1) + "\n# " + id(4) + " a key inside a comment is a comment\n");
      same(read.refused(), null, "taken");
      same(read.ids(), Set.of(id(1), id(2), id(3)), "the three keys, and not the one inside a comment");
      same(read.skipped(), List.of(), "with nothing skipped");
      same(parse("").ids(), Set.of(), "an empty file is no keys");
      same(parse(id(5)).ids(), Set.of(id(5)), "a last line with no line end is read");
    });

    test("a line that isn't a key is named by its number, never its text, and skipped; the rest of the file is taken", () -> {
      // Lines 2 to 7 are bad: capitals, 95 digits, a 32-digit fingerprint, a key with words after it and no #, 95 digits and a byte that
      // isn't ASCII, and a key with a no-break space after it (only ASCII spaces and tabs are taken round a key). Line 8's key has an
      // ASCII space after it, which is fine.
      String capitals = "AB".repeat(48);
      BanList.Read read = parse(id(1) + "\n" + capitals + "\n" + id(3).substring(1) + "\n" + id(4).substring(0, 32) + "\n" + id(5)
          + " DEADBEEF\n" + id(6).substring(1) + "\u00e9\n" + id(7) + "\u00a0\n" + id(8) + " \n");
      same(read.refused(), null, "taken");
      same(read.ids(), Set.of(id(1), id(8)), "the good lines' keys");
      same(read.skipped().size(), 6, "six lines skipped");

      for (int line = 2; line <= 7; line++) {
        ok(read.skipped().get(line - 2).startsWith("line " + line + " skipped: "), "line " + line + " named by its number");
      }

      for (String said : read.skipped()) {
        ok(!said.contains("DEADBEEF") && !said.contains("ABAB") && !said.contains("\u00e9"), "and none of its text is said");
      }
    });

    test("a key's alias from the log (\"alias-\" and 32 hex digits) is a line the ban list takes, as it's written", () -> {
      String alias = "alias-" + "3e".repeat(16);
      BanList.Read read = parse(alias + "   # tripped the sessions cap, 2026-12-02\n" + id(1) + "\nalias-" + "3E".repeat(16) + "\nalias-"
          + "3e".repeat(15) + "\nalias " + "3e".repeat(16) + "\n");
      same(read.ids(), Set.of(alias, id(1)), "the alias and the key");
      same(read.skipped().size(), 3, "an alias in capitals, one of 30 digits, and one with a space for its -, skipped");
    });

    test("at most 20 skipped lines are named, then how many more", () -> {
      BanList.Read read = parse("x\n".repeat(25) + id(1) + "\n");
      same(read.ids(), Set.of(id(1)), "the key is still taken");
      same(read.skipped().size(), BanList.MOST_LINES_NAMED + 1, "20 named and one line for the rest");
      same(read.skipped().get(19), "line 20 skipped: not a key of 96 hex digits in small letters, nor an alias from the log, then an "
          + "optional # comment", "the 20th");
      same(read.skipped().get(20), "and 5 more lines skipped", "then how many more");
    });

    test("bounds: at most 1 MB and 10,000 keys; a file over either is not taken at all", () -> {
      same(parse(keys(0, BanList.MOST_KEYS)).ids().size(), BanList.MOST_KEYS, "10,000 keys are taken");
      BanList.Read over = parse(keys(0, BanList.MOST_KEYS + 1));
      same(over.refused(), "the file has more than 10000 keys", "10,001 are not");
      same(over.ids(), Set.of(), "and none of them is taken");
      String comment = "# " + "x".repeat(BanList.MOST_BYTES - 3) + "\n";
      same(comment.length(), BanList.MOST_BYTES, "(a file of exactly 1 MB)");
      same(parse(comment).refused(), null, "1 MB is taken");
      same(parse(comment + id(1)).refused(), "the file is over 1048576 bytes", "1 MB and more is not");
    });

    test("open: the file must be there and good, or the server doesn't start; its keys are refused from then on", () -> {
      Path folder = folder();

      try {
        Path file = folder.resolve(FILE);
        throwsWith(() -> BanList.open(file, new OpenApprovals(), line -> { }), "the file isn't there", "no file");
        write(file, keys(0, BanList.MOST_KEYS + 1));
        throwsWith(() -> BanList.open(file, new OpenApprovals(), line -> { }), "more than 10000 keys", "a file over a bound");
        throwsWith(() -> BanList.open(folder.resolve("none").resolve(FILE), new OpenApprovals(), line -> { }), "isn't a folder",
            "a folder that isn't there");
        write(file, "# who and why\n" + id(1) + "\nnot a key\n");
        OpenApprovals approvals = new OpenApprovals();
        List<String> log = new ArrayList<>();
        BanList.open(file, approvals, log::add);
        ok(!approvals.approved(id(1)), "the key on the list is refused");
        ok(approvals.approved(id(2)), "any other is taken");
        same(log, List.of("ban list: read, 1 keys banned", "ban list: line 3 skipped: not a key of 96 hex digits in small letters, nor "
            + "an alias from the log, then an optional # comment"), "and the log says how many, and which line it skipped");
      } finally {
        remove(folder);
      }
    });

    test("a change is read at the next look, and a new ban ends that key's sessions; a bad change or a deleted file keeps the last good "
        + "list, said once", () -> {
      Path folder = folder();

      try {
        Path file = folder.resolve(FILE);
        write(file, id(1) + "\n");
        OpenApprovals approvals = new OpenApprovals();
        BanList bans = BanList.open(file, approvals, line -> { });
        same(approvals.takeRevoked(), List.of(id(1)), "(the start's own ban, handed to the relay's first turn)");
        same(bans.turn(), new BanList.Turn(true, null, List.of()), "unchanged: nothing read, nothing said");

        write(file, id(1) + "\n" + id(2) + "  # banned while playing\n");
        same(bans.turn(), new BanList.Turn(true, null, List.of("read, 2 keys banned")), "changed: read again");
        ok(!approvals.approved(id(2)), "the new key is refused");
        same(approvals.takeRevoked(), List.of(id(2)), "and its sessions are ended at the relay's next turn");

        write(file, keys(0, BanList.MOST_KEYS + 1));
        same(bans.turn(), new BanList.Turn(false, "the file has more than 10000 keys", List.of("the file has more than 10000 keys; the "
            + "last good list, of 2 keys, is kept")), "a file over a bound: not taken, and said");
        ok(!approvals.approved(id(1)) && !approvals.approved(id(2)), "the last good list is still in force");
        same(bans.turn().lines(), List.of(), "said once only");

        Files.delete(file);
        same(bans.turn().lines(), List.of("the file isn't there; the last good list, of 2 keys, is kept"), "a deleted file keeps the list");
        same(bans.turn().lines(), List.of(), "said once only");
        ok(!approvals.approved(id(2)), "so a mistake never lets every banned key back in at once");

        if (POSIX) {
          write(file, id(3) + "\n");
          Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-rw-rw-"));
          same(bans.turn().taken(), false, "a file anyone may write is not read");
          ok(approvals.approved(id(3)) && !approvals.approved(id(2)), "and the last good list stays");
        }

        write(file, "# nobody is banned now\n");
        same(bans.turn().lines(), List.of("read, 0 keys banned"), "a file with no keys takes every ban away");
        ok(approvals.approved(id(1)) && approvals.approved(id(2)), "so both keys are taken again");
      } finally {
        remove(folder);
      }
    });

    test("the ban list's folder must be the server's own with rights for nobody else (0700): one others may read is refused at the "
        + "start, where the file system has owners (the Linux the checks run on)", () -> {
      if (!POSIX) {
        ok(true, "(this file system has no owners or modes: the row runs where it has)");
        return;
      }

      Path folder = folder();

      try {
        Path file = folder.resolve(FILE);
        write(file, id(1) + "\n");
        Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwxr-xr-x"));
        throwsWith(() -> BanList.open(file, new OpenApprovals(), line -> { }), "with rights for nobody else (0700)",
            "a folder anyone may read and list (0755)");
        Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwx------"));
        ok(BanList.open(file, new OpenApprovals(), line -> { }) != null, "and the same folder at 0700 is taken");
      } finally {
        remove(folder);
      }
    });

    test("the looks' own thread: a look that throws, or one that hangs past its time, stops the looks, says why, and tells the server "
        + "once", () -> {
      Path folder = folder();

      try {
        Path file = folder.resolve(FILE);
        write(file, "# nobody\n");
        BanList throwing = BanList.open(file, new OpenApprovals(), line -> { });
        List<String> lines = new CopyOnWriteArrayList<>();
        AtomicInteger told = new AtomicInteger();
        AtomicInteger looks = new AtomicInteger();
        CountDownLatch failed = new CountDownLatch(1);
        throwing.start(lines::add, () -> {
          told.incrementAndGet();
          failed.countDown();
        }, () -> {
          looks.incrementAndGet();
          throw new IllegalStateException("a look that throws");
        }, 60_000);

        try {
          ok(failed.await(10, TimeUnit.SECONDS), "a look that throws: the server is told");
          Thread.sleep(2500);
          same(told.get(), 1, "once only");
          same(looks.get(), 1, "and no look runs after it");
          ok(lines.stream().anyMatch(l -> l.startsWith("ban list: stopped by an error nobody expected")), "the log says why");
        } finally {
          throwing.stopTurns();
        }

        BanList hanging = BanList.open(file, new OpenApprovals(), line -> { });
        List<String> hungLines = new CopyOnWriteArrayList<>();
        AtomicInteger hungTold = new AtomicInteger();
        CountDownLatch hung = new CountDownLatch(1);
        hanging.start(hungLines::add, () -> {
          hungTold.incrementAndGet();
          hung.countDown();
        }, () -> {
          try {
            Thread.sleep(8000);
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
          }

          return new BanList.Turn(true, null, List.of());
        }, 300);

        try {
          ok(hung.await(10, TimeUnit.SECONDS), "a look that hangs past its 300 ms: the server is told");
          Thread.sleep(2500);
          same(hungTold.get(), 1, "once only");
          ok(hungLines.stream().anyMatch(l -> l.startsWith("ban list: a read of the file hasn't finished in 300 ms")
              && l.endsWith("; the server stops, for systemd to start it again")), "the log says why, and what happens next");
        } finally {
          hanging.stopTurns();
        }
      } finally {
        remove(folder);
      }
    });

    test("deploy/banned.txt, the file a deploy starts from, explains itself at its top and bans nobody", () -> {
      byte[] bytes = Files.readAllBytes(Path.of("..", "deploy", "banned.txt"));
      BanList.Read read = BanList.parse(bytes);
      same(read.refused(), null, "taken");
      same(read.ids(), Set.of(), "no key");
      same(read.skipped(), List.of(), "and no line skipped");
      String text = new String(bytes, StandardCharsets.US_ASCII);
      ok(text.startsWith("#"), "it starts with its explanation");
      ok(text.contains("96 hex digits") && text.contains("sudo -u avpx"),
          "which says what a key is, and how to edit it as the server's user");
    });
  }
}
