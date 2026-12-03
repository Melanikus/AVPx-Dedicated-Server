package avpx.v2;

import java.util.List;

// What a version 2 relay asks about approved players (CRYPTO.md section 6, server #24). Written 2026-11-09 by Melanikus for AVPx
// Dedicated Server. The server's own is the access store (avpx/access/AccessStore.java), which the owner's decisions change; the tests
// have their own.
//
// The relay's one thread carries every game, so neither call may wait for a disk or a lock someone else holds: the access store takes
// the owner's decisions on a thread of its own, and these only read what it has found.
public interface Approvals {
  // Whether this id (96 hex digits, small letters: a player's whole SHA-384, Identity.idHex) is an approved player's, as the owner's last
  // decision taken left the approved set. Never the 16-byte fingerprint: a machine compares the whole hash (CRYPTO.md section 8).
  boolean approved(String id);

  // The ids whose approval was taken back since the last time this was asked, each once. The relay asks once a turn, and ends those
  // players' sessions. By then, approved already says no for each of them. On an open relay an entry may be an alias instead (Alias.java),
  // as its ban list may name one: the relay ends the sessions of the key whose alias it is.
  List<String> takeRevoked();

  // This id's alias on this server (Alias.java; the owner, 2026-12-02, RULINGS R-SRV-14), or null where there's none: an open relay's
  // approvals have one, a relay that approves players doesn't (its owner knows each player by their request). Added 2026-12-02 by Melanikus
  // (Frost) for AVPx Dedicated Server.
  default String aliasOf(String id) {
    return null;
  }
}
