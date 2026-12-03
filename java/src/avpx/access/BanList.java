package avpx.access;

import avpx.v2.OpenApprovals;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;

// AN OPEN RELAY'S BAN LIST, not written yet: what the tests ask of it, doing nothing. Written 2026-12-02 by Melanikus (Frost) for AVPx
// Dedicated Server, for the RED run of BanListTest.java.
public final class BanList {
  public static final int MOST_KEYS = 10_000;
  public static final int MOST_BYTES = 1024 * 1024;
  public static final int MOST_LINES_NAMED = 20;

  public static final class Refused extends Exception {
    private static final long serialVersionUID = 1L;

    Refused(String words) {
      super("ban list: " + words);
    }
  }

  record Read(Set<String> ids, List<String> skipped, String refused) {
  }

  static Read parse(byte[] bytes) {
    return new Read(Set.of(), List.of(), null);
  }

  record Turn(boolean taken, String why, List<String> lines) {
  }

  private BanList() {
  }

  public static BanList open(Path file, OpenApprovals approvals, Consumer<String> log) throws Refused {
    return new BanList();
  }

  Turn turn() {
    return new Turn(true, null, List.of());
  }

  public void start(Consumer<String> log, Runnable whenFailed) {
  }

  public void stopTurns() {
  }
}
