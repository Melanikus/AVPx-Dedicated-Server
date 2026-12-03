package avpx.v2;

import java.util.List;

// RED STUB, replaced by the next commit: today's rule, where a version 2 relay takes approved players only, and nobody is approved.
// Written 2026-12-02 by Melanikus (Frost) for AVPx Dedicated Server, so the open relay's test fails first.
public final class OpenApprovals implements Approvals {
  @Override
  public boolean approved(String id) {
    return false;
  }

  @Override
  public List<String> takeRevoked() {
    return List.of();
  }
}
