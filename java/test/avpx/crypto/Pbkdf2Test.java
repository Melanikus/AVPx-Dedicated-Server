package avpx.crypto;

import static avpx.testing.Tests.hex;
import static avpx.testing.Tests.notSame;
import static avpx.testing.Tests.same;
import static avpx.testing.Tests.test;

import java.util.HexFormat;

// The tests of Pbkdf2.java: PBKDF2-HMAC-SHA-256 against RFC 7914's own vectors (section 11, "Test Vectors for PBKDF2 with HMAC-SHA-256").
// Written 2026-12-02 by Melanikus for AVPx Dedicated Server.
//
// Pbkdf2 IS Java's own SecretKeyFactory, so Java can't be its own check: the answers come from the RFC (rfc7914.txt, sha256
// df55932f8b6a5d271f36a634d91a25903724e189ba6c120bf7257cd47f10b197, 29,222 bytes, fetched 2026-12-02; section 11, its line
// 623). They are 64 bytes long there (dkLen 64); a relay keeps 32, which is PBKDF2's
// first block, so the first 32 bytes of each.
public final class Pbkdf2Test {
  private Pbkdf2Test() {
  }

  private static byte[] h(String hex) {
    return HexFormat.of().parseHex(hex);
  }

  private static byte[] latin(String text) {
    byte[] b = new byte[text.length()];

    for (int i = 0; i < b.length; i++) {
      b[i] = (byte) text.charAt(i);
    }

    return b;
  }

  public static void register() {
    test("PBKDF2-HMAC-SHA-256 gives RFC 7914's own answers (section 11: passwd/salt, 1 round; Password/NaCl, 80,000 rounds), first 32 bytes",
        () -> {
          same(hex(Pbkdf2.derive("passwd".toCharArray(), latin("salt"), 1)),
              "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc", "passwd, salt, 1 round");
          same(hex(Pbkdf2.derive("Password".toCharArray(), latin("NaCl"), 80000)),
              "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56", "Password, NaCl, 80,000 rounds");
        });

    test("PBKDF2 gives 32 bytes, the same for the same input, and something else for another salt or another round count", () -> {
      byte[] salt = h("000102030405060708090a0b0c0d0e0f");
      byte[] a = Pbkdf2.derive("correct horse battery".toCharArray(), salt, 1000);

      same(a.length, Pbkdf2.HASH_BYTES, "32 bytes");
      same(hex(Pbkdf2.derive("correct horse battery".toCharArray(), salt, 1000)), hex(a), "the same input, the same bytes");
      notSame(hex(Pbkdf2.derive("correct horse battery".toCharArray(), h("000102030405060708090a0b0c0d0e0e"), 1000)), hex(a),
          "another salt");
      notSame(hex(Pbkdf2.derive("correct horse battery".toCharArray(), salt, 1001)), hex(a), "another round count");
    });
  }
}
