package avpx.v2;

import static avpx.testing.Tests.ok;
import static avpx.testing.Tests.same;
import static avpx.testing.Tests.test;
import static avpx.testing.Tests.throwsAny;

import java.util.HexFormat;

// The tests of RelayPassword.java: what a relay's password may be, and the settings object the tool prints. Written 2026-12-02
// for AVPx Dedicated Server.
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

  // A PASSWORD message as PROTOCOL.md section 2 lays it out: AVPR, version 1, type 16, 0, 0, the guess from byte 8, zeros to 63
  private static byte[] passwordMessage(String guess) {
    byte[] m = new byte[avpx.relay.Protocol.MESSAGE_BYTES];
    m[0] = 'A';
    m[1] = 'V';
    m[2] = 'P';
    m[3] = 'R';
    m[4] = 1;
    m[5] = 16;

    for (int i = 0; i < guess.length(); i++) {
      m[8 + i] = (byte) guess.charAt(i);
    }

    return m;
  }

  private static byte[] changed(byte[] m, int at, int value) {
    byte[] c = m.clone();
    c[at] = (byte) value;
    return c;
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

    test("a PASSWORD message (type 16) gives its guess: AVPR, version 1, bytes 8 on the characters, then zeros to 59; 52 fills them", () -> {
      char[] got = RelayPassword.guessOf(passwordMessage("twelve chars plus"));

      same(got == null ? null : new String(got), "twelve chars plus", "the guess, as typed");

      char[] full = RelayPassword.guessOf(passwordMessage(new String(of(52, 'q'))));

      same(full == null ? -1 : full.length, 52, "52 characters, bytes 8 to 59");
      same(avpx.relay.Protocol.decode(passwordMessage("twelve chars plus")), null, "version 1's decode refuses type 16: only sealed");
    });

    test("anything else isn't a PASSWORD message, and gives no guess: the wrong size, magic, version, type, a byte that must be 0, a hole",
        () -> {
          byte[] good = passwordMessage("twelve chars plus");

          // the control: the message these are all made from gives a guess, so a refusal below is the change's, not a reader that reads none
          ok(RelayPassword.guessOf(good) != null, "the message itself gives a guess");
          same(RelayPassword.guessOf(java.util.Arrays.copyOf(good, 63)), null, "63 bytes");
          same(RelayPassword.guessOf(java.util.Arrays.copyOf(good, 65)), null, "65 bytes");
          same(RelayPassword.guessOf(changed(good, 0, 'B')), null, "another magic");
          same(RelayPassword.guessOf(changed(good, 4, 2)), null, "version 2 in the inner message");
          same(RelayPassword.guessOf(changed(good, 5, 15)), null, "another type (ECHO_BACK)");
          same(RelayPassword.guessOf(changed(good, 6, 1)), null, "a reserved byte not 0");
          same(RelayPassword.guessOf(changed(good, 62, 1)), null, "a padding byte not 0");
          same(RelayPassword.guessOf(passwordMessage("")), null, "no characters at all");
          same(RelayPassword.guessOf(changed(good, 10, 9)), null, "a tab among them");
          same(RelayPassword.guessOf(changed(good, 9, 0x80)), null, "a byte past 126");
          same(RelayPassword.guessOf(changed(good, 40, 'x')), null, "a character after the zeros begin (a hole in the guess)");
        });

    test("the PASSWORD message a game sends gives back, read as the relay reads it, the very password: 12 characters and 52; one the "
        + "message can't hold is refused", () -> {
      for (String p : new String[] {"twelve chars plus", "q".repeat(52)}) {
        char[] read = RelayPassword.guessOf(RelayPassword.message(p.toCharArray()));
        same(read == null ? null : new String(read), p, p.length() + " characters, there and back");
      }

      byte[] m = RelayPassword.message("twelve chars plus".toCharArray());
      same(m.length, avpx.relay.Protocol.MESSAGE_BYTES, "64 bytes");
      same(m[5] & 0xff, avpx.relay.Protocol.Type.PASSWORD, "type 16");
      throwsAny(() -> RelayPassword.message("q".repeat(53).toCharArray()), "53 characters: more than the message holds");
      throwsAny(() -> RelayPassword.message("tab\there, twelve".toCharArray()), "a tab: not printable ASCII");
      throwsAny(() -> RelayPassword.message(new char[0]), "none at all");
    });

    test("a typed password is right only when it works out to the hash the settings hold, with their salt and rounds", () -> {
      byte[] salt = HexFormat.of().parseHex("00112233445566778899aabbccddeeff");
      byte[] hash = avpx.crypto.Pbkdf2.derive("twelve chars plus".toCharArray(), salt, 1000);
      ok(RelayPassword.isRight("twelve chars plus".toCharArray(), salt, 1000, hash), "the password itself: right");
      ok(!RelayPassword.isRight("twelve chars plut".toCharArray(), salt, 1000, hash), "one character off: wrong");
      ok(!RelayPassword.isRight("twelve chars plus".toCharArray(), salt, 1001, hash), "the right password, another round count: wrong");
    });

    test("two typings are the same only when every character is: one that differs, a length that differs, and a character past 255 "
        + "that a byte would make the same, all differ", () -> {
      ok(RelayPassword.sameTyping("twelve chars plus".toCharArray(), "twelve chars plus".toCharArray()), "the same typing twice");
      ok(!RelayPassword.sameTyping("twelve chars plus".toCharArray(), "twelve chars plut".toCharArray()), "one character differs");
      ok(!RelayPassword.sameTyping("twelve chars plus".toCharArray(), "twelve chars plu".toCharArray()), "one shorter");
      char[] wide = "twelve chars plus".toCharArray();
      wide[0] = (char) ('t' + 256);
      ok(!RelayPassword.sameTyping("twelve chars plus".toCharArray(), wide), "a character 256 past the other's: as a byte, the same");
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
