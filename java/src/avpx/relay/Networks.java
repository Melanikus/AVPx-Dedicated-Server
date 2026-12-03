package avpx.relay;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

// The network an address is in, for the limits one network may not go past (an open relay's caps: the owner, 2026-12-02, RULINGS R-ACC-1).
// Written 2026-12-02 by Melanikus (Frost) for AVPx Dedicated Server.
//
// For an IPv4 address it's the address's /24, its first three numbers: 203.0.113.7 is in 203.0.113.0/24. One home, an office or a
// carrier's pool of shared addresses usually sits inside one /24, and so does a cheap block of addresses someone rents to flood with. A cap
// per address alone lets one block of 256 addresses take 256 times that cap; a cap per /24 makes a flood need many networks, not one.
//
// The relay takes IPv4 only (RelaySockets.java drops anything else), so any other text is its own network, the whole of it: this never
// puts two addresses together that might not belong together. If the relay ever takes IPv6, its networks are /56s (what one home is
// usually given), and they go in here with it.
public final class Networks {
  private Networks() {
  }

  private static final Pattern IPV4 = Pattern.compile("([0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3})\\.[0-9]{1,3}");

  // The network address is in: "a.b.c.0/24" for an IPv4 address a.b.c.d, or address itself for anything else
  public static String of(String address) {
    Matcher m = IPV4.matcher(address);
    return m.matches() ? m.group(1) + ".0/24" : address;
  }
}
