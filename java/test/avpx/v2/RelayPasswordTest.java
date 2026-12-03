package avpx.v2;

import static avpx.testing.Tests.ok;
import static avpx.testing.Tests.same;
import static avpx.testing.Tests.test;

import java.util.HexFormat;

// The tests of RelayPassword.java: what a relay's password may be, and the settings object the tool prints. Written 2026-12-02 by
// Melanikus for AVPx Dedicated Server.
public final class RelayPasswordTest {
  private RelayPasswordTest() {
  }

  private static char[] of(int n, char c) {
    char[] p = new char[n];

    for (int i = 0; i < n; i++) {
      p[i] = c;
    }

    return p;
  }

  public static void register() {
    test("a password is 12 to 52 printable ASCII characters: 11 is refused as too short (it's a friends-only server's only wall)", () -> {
      String why = RelayPassword.whyRefused(of(11, 'a'));

      ok(why != null && why.contains("12"), "11 characters: refused, and the reason names the 12: " + why);
      same(RelayPassword.whyRefused(of(12, 'a')), null, "12 characters: taken");
      same(RelayPassword.whyRefused("a long one, with spaces & signs: ~!".toCharArray()), null, "spaces and signs are printable ASCII");
      same(RelayPassword.whyRefused(of(52, 'z')), null, "52 characters: taken (what fits in the message's bytes 8 to 59)");
      ok(RelayPassword.whyRefused(of(53, 'z')) != null, "53 characters: refused, it wouldn't fit the message");
    });

    test("a password with a character outside printable ASCII is refused: a tab, a NUL, a byte past 126, a letter with an accent", () -> {
      char[] tab = of(12, 'a');
      tab[5] = (char) 9;
      char[] nul = of(12, 'a');
      nul[11] = (char) 0;
      char[] del = of(12, 'a');
      del[0] = (char) 127;
      char[] accent = of(12, 'a');
      accent[3] = (char) 0xe9;

      ok(RelayPassword.whyRefused(tab) != null, "a tab");
      ok(RelayPassword.whyRefused(nul) != null, "a NUL");
      ok(RelayPassword.whyRefused(del) != null, "DEL, 127");
      ok(RelayPassword.whyRefused(accent) != null, "an e with an accent (0xe9): one character, but not one byte the game and tool agree on");
      ok(RelayPassword.whyRefused(new char[0]) != null, "none at all");
    });

    test("the settings object the tool prints is Settings' field, exactly: salt (32 hex), iterations, hash (64 hex), small letters", () -> {
      HexFormat hex = HexFormat.of();
      byte[] salt = hex.parseHex("00112233445566778899aabbccddeeff");
      byte[] hash = hex.parseHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");

      same(RelayPassword.settingsObject(salt, 600000, hash), "\"password\": {\n  \"salt\": \"00112233445566778899aabbccddeeff\",\n"
          + "  \"iterations\": 600000,\n  \"hash\": \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n}", "the object");
    });
  }
}
