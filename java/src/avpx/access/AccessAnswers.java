package avpx.access;

import avpx.v2.Approvals;
import java.util.function.BooleanSupplier;

// Who answers a player's access request (POST /v1/access-requests, list/AccessRequests.java). Written 2026-12-02 by Melanikus (Frost) for
// AVPx Dedicated Server.
//
// A relay that approves players answers from its access store (AccessStore.java): the request is kept, and waits for the owner's
// decision. An open relay (the owner, 2026-12-02, RULINGS R-ACC-1: "Completely open, they auto send and server auto accepts their unique
// key") answers at once, from its ban list, and keeps nothing: open() below.
public interface AccessAnswers {
  // A request the list has already checked: the fingerprint and id worked out from good keys, the name held to AccessStore.isName.
  // newAllowed: the list's limit on new requests from the sender's address and network, asked only for a request that would be kept.
  AccessStore.Reply request(String fingerprint, String id, String name, long now, BooleanSupplier newAllowed);

  // An open relay's answers: "approved" for any key its ban list doesn't name, "refused" for one it does, the same answer handshake A
  // then gives that key (refusal 22). Nothing is kept, so newAllowed is never asked: there is no request to keep, and a stranger asking a
  // million times fills nothing. The list's own limits on every try still hold (AccessLimits.java, asked before the body is read).
  static AccessAnswers open(Approvals approvals) {
    return (fingerprint, id, name, now, newAllowed) -> {
      if (!AccessStore.isFingerprint(fingerprint) || !AccessStore.isId(id) || !id.startsWith(fingerprint) || !AccessStore.isName(name)) {
        throw new IllegalArgumentException("AccessAnswers.open: a fingerprint, id and name the list has checked");
      }

      return approvals.approved(id) ? AccessStore.Reply.APPROVED : AccessStore.Reply.REFUSED;
    };
  }
}
