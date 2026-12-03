package avpx.v2;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

// AN OPEN RELAY'S APPROVALS. The owner, 2026-12-02 (RULINGS R-ACC-1): "Completely open, they auto send and server auto accepts their unique
// key". Every player's key is taken, unless the server's ban list names it. Written 2026-12-02 by Melanikus (Frost) for AVPx Dedicated
// Server.
//
// What it keeps: the ban list, and nothing else. Nothing is kept for a key that isn't banned, so a stranger who makes a million new keys
// costs nothing here. What holds a stranger back on an open relay is the relay's caps (per address, per network, per key, and the
// handshake's own: SealedRelay.Limits, RelayCore.Limits), not this.
//
// What a ban does: a banned key's A1 is refused (refusal 22, CRYPTO.md section 16, the same as a key a relay that approves players hasn't
// approved), and a key newly banned has its sessions, games and ports ended at the relay's next turn (takeRevoked, as a revoke does).
//
// A ban may name the key's alias on this server instead (Alias.java; the owner, 2026-12-02, RULINGS R-SRV-14): what the log says about a
// key that tripped a cap, which is all an operator sees. A key is banned if the list names it or its alias.
//
// The relay's one thread asks approved for each A1 and takeRevoked once a turn, and neither may wait (Approvals says why). The ban list is
// set from another thread, the one that reads its file, so the set is swapped whole and never changed in place, and the newly banned wait
// in a list that both sides hold for an instant only.
public final class OpenApprovals implements Approvals {
  private volatile Set<String> banned = Set.of();
  private final List<String> newlyBanned = new ArrayList<>();
  private final Alias alias;

  // With no alias secret: a ban names keys only (the tests' own)
  public OpenApprovals() {
    this(null);
  }

  // alias: this server's aliases (Alias.java), or null for none
  public OpenApprovals(Alias alias) {
    this.alias = alias;
  }

  // The ban list as it now stands: ids of 96 hex digits in small letters (Identity.idHex), or aliases (Alias.java). Each is refused from
  // now on, and each that wasn't on the list before has its sessions ended at the relay's next turn. An id taken off the list may come in
  // again.
  public void banned(Set<String> ids) {
    Set<String> now = Set.copyOf(ids);
    Set<String> before = banned;
    List<String> added = new ArrayList<>();

    for (String id : now) {
      if (!before.contains(id)) {
        added.add(id);
      }
    }

    banned = now;

    synchronized (newlyBanned) {
      newlyBanned.addAll(added);
    }
  }

  @Override
  public boolean approved(String id) {
    Set<String> now = banned;
    return !now.contains(id) && (alias == null || !now.contains(alias.of(id)));
  }

  @Override
  public String aliasOf(String id) {
    return alias == null ? null : alias.of(id);
  }

  @Override
  public List<String> takeRevoked() {
    synchronized (newlyBanned) {
      List<String> out = List.copyOf(newlyBanned);
      newlyBanned.clear();
      return out;
    }
  }
}
