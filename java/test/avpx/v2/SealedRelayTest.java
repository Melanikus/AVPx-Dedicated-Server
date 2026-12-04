package avpx.v2;

import static avpx.testing.Tests.bytes;
import static avpx.testing.Tests.notSame;
import static avpx.testing.Tests.ok;
import static avpx.testing.Tests.same;
import static avpx.testing.Tests.test;

import avpx.crypto.MlKem;
import avpx.crypto.P384;
import avpx.relay.Message;
import avpx.relay.Protocol;
import avpx.relay.Protocol.Type;
import avpx.relay.RelayCore;
import avpx.relay.RelayCore.Out;
import avpx.testing.ScriptedRandom;
import avpx.testing.SeededRandom;
import avpx.testing.TestApprovals;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

// The tests of SealedRelay.java: a version 2 relay, handed datagrams as a game sends them, with no socket opened. Written 2026-11-09 by
// Melanikus for AVPx Dedicated Server. Each refusal is checked by its number in CRYPTO.md section 16, as the relay counts it.
public final class SealedRelayTest {
  private SealedRelayTest() {
  }

  private static final String REGION = "virginia";
  private static final int CONTROL = 27500;
  private static final int[] PORTS = {27501, 27502};
  private static final byte[] PASS_KEY = bytes(32, 0x5a);
  // At the start of a 10-second slot, so a cookie's life (10 to 20 s) can be checked to the millisecond
  private static final long NOW = 1_700_000_000_000L;
  private static final HandshakeA.RelayKeys KEYS = HandshakeA.RelayKeys.of(P384.generate(ScriptedRandom.seeded(20)),
      MlKem.generate(ScriptedRandom.seeded(21)));

  // The approved players' fingerprints, as the relay asks for them at each A1. Every test player (identity) is in it; a stranger isn't.
  // A test that revokes takes one out, as the access store would.
  private static final Set<String> APPROVED = new HashSet<>();
  private static final TestApprovals APPROVALS = TestApprovals.of(APPROVED::contains);

  // Test player number seed's identity, approved
  private static Identity identity(int seed) {
    Identity id = stranger(seed);
    APPROVED.add(Identity.idHex(id.p384Public(), id.kemPublic()));
    return id;
  }

  // An identity that nobody approved
  private static Identity stranger(int seed) {
    return Identity.of(P384.generate(ScriptedRandom.seeded(seed + 2000)), MlKem.generate(ScriptedRandom.seeded(seed + 3000)));
  }

  private static String fingerprintOf(Identity id) {
    return Identity.idHex(id.p384Public(), id.kemPublic());
  }

  private static SealedRelay relay(SealedRelay.Limits limits, RelayCore.Limits coreLimits) {
    return new SealedRelay(CONTROL, PORTS, REGION, PASS_KEY, KEYS, APPROVALS, SeededRandom.of(5), ScriptedRandom.seeded(6),
        coreLimits, limits, NOW);
  }

  private static SealedRelay relay() {
    return relay(new SealedRelay.Limits(), new RelayCore.Limits());
  }

  // An open relay (OpenApprovals: any key, nobody banned), with these limits
  private static SealedRelay openRelay(SealedRelay.Limits limits) {
    return new SealedRelay(CONTROL, PORTS, REGION, PASS_KEY, KEYS, new OpenApprovals(), SeededRandom.of(5), ScriptedRandom.seeded(6),
        new RelayCore.Limits(), limits, NOW);
  }

  private static byte[] changed(byte[] d, int at, int to) {
    byte[] c = d.clone();
    c[at] = (byte) to;
    return c;
  }

  private static List<Out> sendAll(SealedRelay relay, String address, int port, List<byte[]> datagrams, long now) {
    List<Out> out = new ArrayList<>();

    for (byte[] d : datagrams) {
      out.addAll(relay.receive(CONTROL, address, port, d, now));
    }

    return out;
  }

  // A0, COOKIE_ASK: fragment 0 of 1, of no bytes, with no cookie
  private static byte[] a0(byte[] id) {
    return Fragments.cut(Fragments.toRelay(), SealedRelay.COOKIE_ASK, id, new byte[16], new byte[0]).get(0);
  }

  // A handshake begun: A0 sent and A0' read; A1 made, as datagrams carrying the cookie, not yet sent
  private record Begun(byte[] id, byte[] cookie, HandshakeA.Initiator game, List<byte[]> a1) {
    byte[] a3(byte[] tag) {
      return Fragments.cut(Fragments.toRelay(), SealedRelay.A3, id, cookie, tag).get(0);
    }
  }

  private static Begun begin(SealedRelay relay, String address, int port, int seed, long now) {
    return begin(relay, address, port, identity(seed), seed, now);
  }

  private static Begun begin(SealedRelay relay, String address, int port, Identity who, int seed, long now) {
    byte[] id = new byte[8];
    ScriptedRandom.seeded(seed + 1000).nextBytes(id);
    List<Out> answer = relay.receive(CONTROL, address, port, a0(id), now);
    ok(answer.size() == 1 && answer.get(0).data().length == SealedRelay.COOKIE_ANSWER_BYTES, "A0': one answer, of 64 bytes, for 1,200");
    byte[] cookie = Arrays.copyOfRange(answer.get(0).data(), 16, 32);
    HandshakeA.Initiator game = HandshakeA.writeA1(REGION, KEYS.p384Public(), KEYS.kemPublic(), who, ScriptedRandom.seeded(seed));
    return new Begun(id, cookie, game, Fragments.cut(Fragments.toRelay(), SealedRelay.A1, id, cookie, game.a1()));
  }

  // A2, put together from the relay's datagrams
  private static byte[] a2Of(List<Out> outs) {
    Fragments.Assembly assembly = new Fragments.Assembly(Fragments.read(Fragments.toRelay(), outs.get(0).data()));

    for (Out o : outs) {
      Fragments.Fragment f = Fragments.read(Fragments.toRelay(), o.data());
      ok(f != null && f.kind() == SealedRelay.A2 && assembly.add(f), "an A2 datagram");
    }

    return assembly.message();
  }

  // Handshake A over the control port, datagram by datagram as a game sends them: the game's channel
  private static Channel handshake(SealedRelay relay, String address, int port, int seed, long now) {
    return handshakeAs(relay, address, port, identity(seed), seed, now);
  }

  private static Channel handshakeAs(SealedRelay relay, String address, int port, Identity who, int seed, long now) {
    Begun begun = begin(relay, address, port, who, seed, now);
    List<Out> a2 = sendAll(relay, address, port, begun.a1(), now);
    same(a2.size(), 3, "A2: 3 datagrams, for A1's 5");

    for (Out o : a2) {
      same(o.data().length, 1200, "each of 1,200 bytes");
    }

    HandshakeA.Initiator.Done done = begun.game().readA2(a2Of(a2));
    ok(done != null, "the game takes A2: the relay is proved");
    same(relay.receive(CONTROL, address, port, begun.a3(done.a3()), now).size(), 0, "A3 has no answer");
    return Channel.gameSide(done.keys(), now);
  }

  // A game, as the relay sees it: where it sends control messages from, and its sealed channel
  private record Player(String address, int port, Channel channel) {
    List<Out> say(SealedRelay relay, int toPort, int fromPort, Message m, long now) {
      return relay.receive(toPort, address, fromPort, channel.seal(Protocol.encode(m), now), now);
    }

    List<Out> say(SealedRelay relay, Message m, long now) {
      return say(relay, CONTROL, port, m, now);
    }

    Message hear(Out o, long now) {
      byte[] message = channel.open(o.data(), now);
      return message == null ? null : Protocol.decode(message);
    }

    // A 64-byte inner message as given, sealed, to the control port: for a type version 1's encode doesn't make (PASSWORD)
    List<Out> sayRaw(SealedRelay relay, byte[] message, long now) {
      return relay.receive(CONTROL, address, port, channel.seal(message, now), now);
    }
  }

  private static final String RELAY_PASSWORD = "twelve chars plus";
  private static final byte[] PASSWORD_SALT = bytes(16, 0x33);
  private static final int PASSWORD_ROUNDS = 1000;   // quick, for the tests; a relay's are 100,000 or more

  private static PasswordChecks passwordChecks() {
    return new PasswordChecks(PASSWORD_SALT, PASSWORD_ROUNDS,
        avpx.crypto.Pbkdf2.derive(RELAY_PASSWORD.toCharArray(), PASSWORD_SALT, PASSWORD_ROUNDS));
  }

  // A PASSWORD message (PROTOCOL.md section 2, type 16): AVPR, version 1, type 16, the guess from byte 8, zeros to 63
  private static byte[] passwordMessage(String guess) {
    byte[] m = new byte[Protocol.MESSAGE_BYTES];
    System.arraycopy("AVPR".getBytes(StandardCharsets.US_ASCII), 0, m, 0, 4);
    m[4] = 1;
    m[5] = (byte) Type.PASSWORD;
    System.arraycopy(guess.getBytes(StandardCharsets.US_ASCII), 0, m, 8, guess.length());
    return m;
  }

  // Turns, until the checks have answered more guesses (right, or wrong) than before; at most 10 s
  private static void settle(SealedRelay relay, long before) throws InterruptedException {
    long until = System.currentTimeMillis() + 10000;

    while (relay.counts.passwordsRight + relay.counts.refused[24] <= before && System.currentTimeMillis() < until) {
      relay.tick(NOW);
      Thread.sleep(5);
    }
  }

  private static Player player(SealedRelay relay, String address, int port, int seed) {
    return new Player(address, port, handshake(relay, address, port, seed, NOW));
  }

  // A game's own sealed packet (CRYPTO.md section 9): AVPG, a counter, then bytes the relay never reads
  private static byte[] gamePacket(int n) {
    byte[] p = new byte[60];
    System.arraycopy("AVPG".getBytes(StandardCharsets.US_ASCII), 0, p, 0, 4);
    p[4] = (byte) n;
    Arrays.fill(p, 12, 60, (byte) (0x30 + n));
    return p;
  }

  public static void register() {
    test("a whole game through a version 2 relay: two handshakes, the game opened and joined, both hellos, READY, the games' packets", () -> {
      SealedRelay relay = relay();
      Player host = player(relay, "10.0.0.1", 5000, 30);
      List<Out> opened = host.say(relay, Message.of(Type.HOST_OPEN), NOW);
      same(opened.size(), 1, "one answer");
      same(opened.get(0).data().length, 104, "sealed: 104 bytes, as the question");
      Message hostOpened = host.hear(opened.get(0), NOW);
      same(hostOpened.type(), Type.HOST_OPENED, "HOST_OPENED, at once: no cookie round inside (CRYPTO.md 5.1, point 11)");
      byte[] token = hostOpened.secret();
      same(host.say(relay, Message.of(Type.ECHO).secret(bytes(16, 9)).number(1), NOW).size(), 0,
          "a sealed ECHO isn't answered: version 2's echo is the A0 round trip (5.1, point 11)");

      Player joiner = player(relay, "10.0.0.2", 6000, 31);
      List<Out> joined = joiner.say(relay, Message.of(Type.JOIN).code(hostOpened.code()), NOW);
      same(joined.size(), 1, "JOIN_PORT to the joiner, and nothing to the host yet (the review's V1-1: only a claimed port is told)");
      same(joined.get(0).address(), "10.0.0.2", "JOIN_PORT goes to the joiner");
      Message joinPort = joiner.hear(joined.get(0), NOW);
      same(joinPort.type(), Type.JOIN_PORT, "the joiner opens JOIN_PORT");
      same(host.channel().open(joined.get(0).data(), NOW), null, "and the host can't open what's sealed for the joiner");
      int slot = joinPort.port();

      // The hellos, sealed, each from its game's own socket: the joiner's claims the port, and the host is told then
      List<Out> told = joiner.say(relay, slot, 6001, Message.of(Type.JOINER_HELLO).secret(joinPort.secret()), NOW);
      same(told.size(), 1, "the joiner's hello: the host is told");
      same(told.get(0).address(), "10.0.0.1", "NEW_JOINER goes to the host");
      same(host.hear(told.get(0), NOW).type(), Type.NEW_JOINER, "the host opens NEW_JOINER: sealed under the host's own session");
      List<Out> ready = host.say(relay, slot, 5001, Message.of(Type.HOST_HELLO).secret(token).port(slot), NOW);
      same(ready.size(), 1, "the host's hello: one answer");
      ok(ready.get(0).from() == slot && ready.get(0).port() == 6001, "from the joiner's port, to the joiner's game's socket");
      same(joiner.hear(ready.get(0), NOW).type(), Type.READY, "READY, sealed for the joiner");

      // The games' own sealed packets go through unread, each way
      List<Out> up = relay.receive(slot, "10.0.0.2", 6001, gamePacket(1), NOW);
      ok(up.size() == 1 && up.get(0).address().equals("10.0.0.1") && up.get(0).port() == 5001, "joiner to host");
      same(up.get(0).data(), gamePacket(1), "byte for byte");
      List<Out> down = relay.receive(slot, "10.0.0.1", 5001, gamePacket(2), NOW);
      ok(down.size() == 1 && down.get(0).address().equals("10.0.0.2") && down.get(0).port() == 6001, "host to joiner");
      same(down.get(0).data(), gamePacket(2), "byte for byte");
      same(relay.receive(slot, "10.0.0.2", 6001, changed(gamePacket(3), 3, 'X'), NOW).size(), 0,
          "a packet that isn't sealed game traffic is never passed on: no plaintext, ever");
      same(relay.receive(slot, "10.0.0.9", 7000, gamePacket(4), NOW).size(), 0, "nor one from a stranger");

      // Handshake B's datagrams (AVPE, exactly 1,200 bytes) go through the joiner's port unread too, each way: B runs from game to game
      byte[] b1 = Fragments.cut(Fragments.hostToJoiner(), HandshakeB.B1, bytes(8, 3), new byte[16], bytes(1713, 0x44)).get(0);
      List<Out> toHost = relay.receive(slot, "10.0.0.2", 6001, b1, NOW);
      ok(toHost.size() == 1 && toHost.get(0).address().equals("10.0.0.1") && toHost.get(0).port() == 5001, "a B datagram, joiner to host");
      same(toHost.get(0).data(), b1, "byte for byte");
      byte[] b2 = Fragments.cut(Fragments.hostToJoiner(), HandshakeB.B2, bytes(8, 3), new byte[16], bytes(3362, 0x45)).get(0);
      List<Out> toJoiner = relay.receive(slot, "10.0.0.1", 5001, b2, NOW);
      ok(toJoiner.size() == 1 && toJoiner.get(0).address().equals("10.0.0.2") && toJoiner.get(0).port() == 6001, "and host to joiner");
      same(toJoiner.get(0).data(), b2, "byte for byte");
      same(relay.receive(slot, "10.0.0.2", 6001, Arrays.copyOf(b1, 1199), NOW).size(), 0, "an AVPE datagram that isn't 1,200 bytes: refused");

      same(relay.counts.refused[19], 2L, "refusal 19, for the two that weren't version 2's on a joiner's port");
      same(relay.counts.dropped, 0L, "and nothing threw");
    });

    test("every datagram rule: A0 one answer of 64 bytes; A1's 5 datagrams, 3 of A2; A3 none; and nothing kept before A1 is whole", () -> {
      SealedRelay relay = relay();
      Begun begun = begin(relay, "10.0.0.1", 5000, 40, NOW);
      same(begun.a1().size(), 5, "A1 is 5 datagrams");

      for (int i = 0; i < 4; i++) {
        same(relay.receive(CONTROL, "10.0.0.1", 5000, begun.a1().get(i), NOW).size(), 0, "A1's datagram " + i + ": no answer");
      }

      same(relay.receive(CONTROL, "10.0.0.1", 5000, begun.a1().get(4), NOW).size(), 3, "its fifth: A2's 3");
      same(relay.counts.started, 1L, "one handshake started");
    });

    test("only an approved player gets an A2: a stranger's A1 is refusal 22, answered with nothing, and nothing is kept", () -> {
      SealedRelay relay = relay();
      same(sendAll(relay, "10.0.0.1", 5000, begin(relay, "10.0.0.1", 5000, stranger(77), 77, NOW).a1(), NOW).size(), 0,
          "a stranger's whole A1: nothing back");
      same(relay.counts.refused[22], 1L, "refusal 22");
      same(relay.counts.started, 0L, "no handshake started");
      same(relay.sessions.size(), 0, "and no session");
      same(sendAll(relay, "10.0.0.1", 5001, begin(relay, "10.0.0.1", 5001, 78, NOW).a1(), NOW).size(), 3, "an approved player's: A2");
    });

    test("a revoke ends the player's sessions at once, with the games they host and the ports they hold, and they can't come back", () -> {
      SealedRelay relay = relay();
      Identity hostId = identity(79);
      Player host = new Player("10.0.0.1", 5000, handshakeAs(relay, "10.0.0.1", 5000, hostId, 79, NOW));
      Identity otherId = identity(80);
      handshakeAs(relay, "10.0.0.2", 6000, otherId, 80, NOW);
      List<Out> opened = host.say(relay, Message.of(Type.HOST_OPEN), NOW);
      Message hostOpened = host.hear(opened.get(0), NOW);
      same(hostOpened.type(), Type.HOST_OPENED, "the host's game is open");
      Player third = player(relay, "10.0.0.3", 7000, 82);
      same(third.hear(third.say(relay, Message.of(Type.JOIN).code(hostOpened.code()), NOW).get(0), NOW).type(), Type.JOIN_PORT,
          "a third player can join it");
      same(relay.sessions.size(), 3, "three sessions");
      APPROVALS.revoke(fingerprintOf(otherId));
      relay.tick(NOW);
      same(relay.sessions.size(), 2, "a revoke the approvals give back at the next tick ends the other player's one session, and leaves "
          + "the host's and the third's");
      APPROVED.remove(fingerprintOf(hostId));
      same(relay.revoke(fingerprintOf(hostId)), 1, "revoking the host ends theirs");
      same(relay.sessions.size(), 1, "only the third's session is left");
      Message after = third.hear(third.say(relay, Message.of(Type.JOIN).code(hostOpened.code()), NOW).get(0), NOW);
      same(after.type(), Type.REFUSED, "and the host's game ended with them: a JOIN to its code is refused");
      same(host.say(relay, Message.of(Type.HOST_KEEP).secret(bytes(16, 1)), NOW).size(), 0, "the host's next sealed message: nothing");
      same(sendAll(relay, "10.0.0.1", 5001, begin(relay, "10.0.0.1", 5001, hostId, 81, NOW).a1(), NOW).size(), 0,
          "and a new handshake of theirs is refused at A1");
      same(relay.counts.refused[22], 1L, "as refusal 22");
      ok(relay.countsLine(NOW + 1000).contains("2 ended by a revoke"), "the counts line says so, with no fingerprint");
    });

    test("anything that isn't version 2 is refused unanswered, by its number: every version 1 message among them", () -> {
      SealedRelay relay = relay();
      byte[] id = bytes(8, 0x11);
      byte[] a0 = a0(id);
      same(relay.receive(CONTROL, "10.0.0.1", 5000, Protocol.encode(Message.of(Type.HOST_OPEN)), NOW).size(), 0, "a version 1 HOST_OPEN");
      same(relay.receive(CONTROL, "10.0.0.1", 5000, Protocol.encode(Message.of(Type.ECHO)), NOW).size(), 0, "a version 1 ECHO");
      same(relay.receive(CONTROL, "10.0.0.1", 5000, Arrays.copyOf(a0, 1199), NOW).size(), 0, "1,199 bytes");
      same(relay.receive(CONTROL, "10.0.0.1", 5000, new byte[1501], NOW).size(), 0, "1,501 bytes");
      same(relay.counts.refused[1], 4L, "four of refusal 1, the wrong size");
      same(relay.receive(CONTROL, "10.0.0.1", 5000, changed(a0, 3, 'X'), NOW).size(), 0, "AVPX");
      same(relay.counts.refused[2], 1L, "refusal 2, another magic");
      same(relay.receive(CONTROL, "10.0.0.1", 5000, changed(a0, 4, 1), NOW).size(), 0, "version 1");
      same(relay.receive(CONTROL, "10.0.0.1", 5000, changed(a0, 4, 3), NOW).size(), 0, "version 3");
      same(relay.counts.refused[3], 2L, "refusal 3, another version");

      for (int kind : new int[] {0, SealedRelay.COOKIE, SealedRelay.A2, 6, 32, 255}) {
        same(relay.receive(CONTROL, "10.0.0.1", 5000, changed(a0, 5, kind), NOW).size(), 0, "kind " + kind);
      }

      same(relay.counts.refused[4], 6L, "refusal 4: unknown kinds, and the relay's own (COOKIE, A2), which it never takes");
      same(relay.receive(CONTROL, "10.0.0.1", 5000, changed(a0, 7, 2), NOW).size(), 0, "an A0 of 2 fragments");
      same(relay.receive(CONTROL, "10.0.0.1", 5000, changed(a0, 20, 1), NOW).size(), 0, "an A0 with a cookie");
      same(relay.receive(CONTROL, "10.0.0.1", 5000, changed(a0, 1199, 1), NOW).size(), 0, "an A0 with a byte that isn't 0");
      same(relay.counts.refused[6], 3L, "refusal 6, not one fragment read only one way");
      byte[] sealedShape = Arrays.copyOf(Fragments.toRelay(), 104);
      sealedShape[4] = 2;
      sealedShape[5] = 33;
      same(relay.receive(CONTROL, "10.0.0.1", 5000, sealedShape, NOW).size(), 0, "104 bytes, of kind 33");
      sealedShape[5] = 32;
      same(relay.receive(CONTROL, "10.0.0.1", 5000, sealedShape, NOW).size(), 0, "104 bytes, sealed, for no session");
      same(relay.counts.noSession, 1L, "for no session");
      same(relay.counts.dropped, 0L, "nothing threw");
    });

    test("A1's cookie is checked before anything is kept: from another port, changed, or 20 s old, it's refused", () -> {
      SealedRelay relay = relay();
      Begun begun = begin(relay, "10.0.0.1", 5000, 41, NOW);
      same(sendAll(relay, "10.0.0.1", 5001, begun.a1(), NOW).size(), 0, "from another port");
      same(sendAll(relay, "10.0.0.2", 5000, begun.a1(), NOW).size(), 0, "from another address");
      List<byte[]> changedCookie = new ArrayList<>();

      for (byte[] d : begun.a1()) {
        changedCookie.add(changed(d, 16, d[16] ^ 1));
      }

      same(sendAll(relay, "10.0.0.1", 5000, changedCookie, NOW).size(), 0, "with its cookie changed");
      same(relay.counts.refused[5], 15L, "every one of those 15 datagrams is refusal 5");
      same(sendAll(relay, "10.0.0.1", 5000, begun.a1(), NOW + 20000).size(), 0, "20 s on, in the third slot: too old");
      same(sendAll(relay, "10.0.0.1", 5000, begun.a1(), NOW + 19999).size(), 3, "a millisecond less, in the second slot: still good");
    });

    test("the same A1 again gets the same A2, byte for byte; another A1 under that id gets nothing", () -> {
      SealedRelay relay = relay();
      Begun begun = begin(relay, "10.0.0.1", 5000, 42, NOW);
      List<Out> first = sendAll(relay, "10.0.0.1", 5000, begun.a1(), NOW);
      List<Out> again = sendAll(relay, "10.0.0.1", 5000, begun.a1(), NOW + 500);
      same(again.size(), 3, "3 datagrams again");
      same(again.get(0).data(), first.get(0).data(), "the first, byte for byte");
      same(again.get(1).data(), first.get(1).data(), "the second");
      same(again.get(2).data(), first.get(2).data(), "and the third");
      same(relay.counts.again, 1L, "counted as sent again");
      same(relay.counts.started, 1L, "and only one handshake started: one set of keys");

      HandshakeA.Initiator other = HandshakeA.writeA1(REGION, KEYS.p384Public(), KEYS.kemPublic(), identity(43), ScriptedRandom.seeded(43));
      List<byte[]> otherA1 = Fragments.cut(Fragments.toRelay(), SealedRelay.A1, begun.id(), begun.cookie(), other.a1());
      same(sendAll(relay, "10.0.0.1", 5000, otherA1, NOW + 600).size(), 0, "another A1 under the same id: nothing");
    });

    test("after a revoke, the same A1 sent again gets nothing, not the A2 kept for it (the access store's review, 4.1)", () -> {
      SealedRelay relay = relay();
      Identity who = identity(83);
      Begun begun = begin(relay, "10.0.0.1", 5000, who, 83, NOW);
      same(sendAll(relay, "10.0.0.1", 5000, begun.a1(), NOW).size(), 3, "A2, before the revoke");
      APPROVED.remove(fingerprintOf(who));
      same(relay.revoke(fingerprintOf(who)), 1, "the revoke gives up the handshake waiting for A3");
      same(sendAll(relay, "10.0.0.1", 5000, begun.a1(), NOW + 500).size(), 0, "the same A1 again, within its 10 s: nothing");
      same(relay.counts.again, 0L, "and it was never sent the kept A2");
    });

    test("if A3 is lost, the game's first sealed message confirms the keys; a wrong A3, or one from elsewhere, confirms nothing", () -> {
      SealedRelay relay = relay();
      Begun lost = begin(relay, "10.0.0.1", 5000, 44, NOW);
      HandshakeA.Initiator.Done done = lost.game().readA2(a2Of(sendAll(relay, "10.0.0.1", 5000, lost.a1(), NOW)));
      Player host = new Player("10.0.0.1", 5000, Channel.gameSide(done.keys(), NOW));
      same(relay.sessions.size(), 0, "no session before a confirmation");

      // Someone on the path who copies the game's first sealed message and sends it from elsewhere confirms nothing
      byte[] firstMessage = host.channel().seal(Protocol.encode(Message.of(Type.HOST_OPEN)), NOW);
      same(relay.receive(CONTROL, "10.0.0.9", 5000, firstMessage, NOW).size(), 0, "the game's first sealed message, copied, from elsewhere");
      same(relay.sessions.size(), 0, "confirms nothing");
      List<Out> opened = host.say(relay, Message.of(Type.HOST_OPEN), NOW);
      same(host.hear(opened.get(0), NOW).type(), Type.HOST_OPENED, "the first sealed message, with no A3: answered");
      same(relay.sessions.size(), 1, "it confirmed the keys");

      Begun wrong = begin(relay, "10.0.0.2", 6000, 45, NOW);
      HandshakeA.Initiator.Done second = wrong.game().readA2(a2Of(sendAll(relay, "10.0.0.2", 6000, wrong.a1(), NOW)));
      byte[] badTag = second.a3().clone();
      badTag[0] ^= 1;
      same(relay.receive(CONTROL, "10.0.0.2", 6000, wrong.a3(badTag), NOW).size(), 0, "a wrong A3");
      same(relay.counts.refused[8], 1L, "refusal 8");
      same(relay.receive(CONTROL, "10.0.0.2", 6001, wrong.a3(second.a3()), NOW).size(), 0, "the right A3, from another port");

      // Someone on the path can ask for a cookie for its own port with the game's id (both are sent in the clear) and copy the game's A3:
      // it still confirms nothing, as A3 must come from A1's own address and port (CRYPTO.md 5.1, point 9)
      byte[] theirCookie = Arrays.copyOfRange(relay.receive(CONTROL, "10.0.0.2", 6001, a0(wrong.id()), NOW).get(0).data(), 16, 32);
      byte[] copied = Fragments.cut(Fragments.toRelay(), SealedRelay.A3, wrong.id(), theirCookie, second.a3()).get(0);
      same(relay.receive(CONTROL, "10.0.0.2", 6001, copied, NOW).size(), 0, "the game's A3, copied, with a good cookie for another port");
      same(relay.sessions.size(), 1, "none of them made a session");
      same(relay.counts.refused[18], 2L, "refusal 18, twice: the copied first sealed message, and the copied A3");
      relay.receive(CONTROL, "10.0.0.2", 6000, wrong.a3(second.a3()), NOW);
      same(relay.sessions.size(), 2, "the right A3, from A1's own address and port: the session");
    });

    test("with A3 lost, first sealed messages that don't open count to A3's own most: after 4, the handshake is given up (7.3)", () -> {
      SealedRelay relay = relay();
      Begun lost = begin(relay, "10.0.0.1", 5000, 46, NOW);
      HandshakeA.Initiator.Done done = lost.game().readA2(a2Of(sendAll(relay, "10.0.0.1", 5000, lost.a1(), NOW)));
      byte[] good = Channel.gameSide(done.keys(), NOW).seal(Protocol.encode(Message.of(Type.HOST_OPEN)), NOW);

      for (int i = 0; i < 4; i++) {
        byte[] bad = good.clone();
        bad[100] ^= (byte) (1 << i);
        same(relay.receive(CONTROL, "10.0.0.1", 5000, bad, NOW).size(), 0, "a first sealed message with a bit of its tag changed: " + (i + 1));
      }

      same(relay.receive(CONTROL, "10.0.0.1", 5000, good, NOW).size(), 0, "after 4 of them, even the good one gets nothing: given up");
      same(relay.sessions.size(), 0, "and there's no session");
    });

    test("an answer with no session is never sent as it is: it's dropped, wiped and counted (7.1)", () -> {
      SealedRelay relay = relay();
      byte[] plain = bytes(64, 7);
      same(relay.sealAll(List.of(new Out(CONTROL, "10.0.0.1", 5000, plain)), NOW), List.of(), "nothing goes out");
      same(relay.counts.unsealed, 1L, "it's counted");
      same(plain, new byte[64], "and its bytes are wiped");
      ok(relay.countsLine(NOW + 1000).contains("1 answers with no session dropped unsent"), "the counts line says so");
    });

    test("a sealed message is taken once: again, or with a bit changed, it's refused (9, 8); after 65,536 bad tags the session ends", () -> {
      SealedRelay relay = relay();
      Player host = player(relay, "10.0.0.1", 5000, 46);
      byte[] keep = host.channel().seal(Protocol.encode(Message.of(Type.HOST_KEEP).secret(bytes(16, 1))), NOW);
      same(relay.receive(CONTROL, "10.0.0.1", 5000, keep, NOW).size(), 1, "taken: a REFUSED for a token of no game");
      same(relay.receive(CONTROL, "10.0.0.1", 5000, keep, NOW).size(), 0, "again: refused");
      same(relay.counts.refused[9], 1L, "refusal 9");
      byte[] next = host.channel().seal(Protocol.encode(Message.of(Type.HOST_OPEN)), NOW);
      byte[] bad = changed(next, 50, next[50] ^ 1);

      for (int i = 0; i < 65536; i++) {
        relay.receive(CONTROL, "10.0.0.1", 5000, bad, NOW);
      }

      same(relay.counts.refused[8], 65536L, "65,536 of refusal 8");
      same(relay.receive(CONTROL, "10.0.0.1", 5000, next, NOW).size(), 0, "then even a true message is refused: the session is over");
      same(relay.sessions.size(), 0, "and gone, its keys wiped");
    });

    test("the limits: one A1 at a time from an address and port, 16 from one address, handshakes started, and sessions in all", () -> {
      SealedRelay relay = relay();
      Begun one = begin(relay, "10.0.0.1", 5000, 47, NOW);
      Begun two = begin(relay, "10.0.0.1", 5000, 48, NOW);
      relay.receive(CONTROL, "10.0.0.1", 5000, one.a1().get(0), NOW);
      relay.receive(CONTROL, "10.0.0.1", 5000, two.a1().get(0), NOW);

      for (int i = 1; i < 4; i++) {
        relay.receive(CONTROL, "10.0.0.1", 5000, one.a1().get(i), NOW);
      }

      same(relay.receive(CONTROL, "10.0.0.1", 5000, one.a1().get(4), NOW).size(), 0,
          "a second handshake from the same address and port took the first's place: the first never finishes");

      SealedRelay many = relay();

      for (int port = 1; port <= 16; port++) {
        many.receive(CONTROL, "10.0.0.3", port, begin(many, "10.0.0.3", port, 100 + port, NOW).a1().get(0), NOW);
      }

      long before = many.counts.overLimit;
      many.receive(CONTROL, "10.0.0.3", 17, begin(many, "10.0.0.3", 17, 117, NOW).a1().get(0), NOW);
      same(many.counts.overLimit, before + 1, "a 17th A1 being put together from one address: refused");

      SealedRelay.Limits slow = new SealedRelay.Limits();
      slow.startRate = 1;
      slow.startBurst = 1;
      SealedRelay limited = relay(slow, new RelayCore.Limits());
      same(sendAll(limited, "10.0.0.1", 5000, begin(limited, "10.0.0.1", 5000, 49, NOW).a1(), NOW).size(), 3, "a first handshake");
      same(sendAll(limited, "10.0.0.1", 5000, begin(limited, "10.0.0.1", 5000, 50, NOW).a1(), NOW).size(), 0,
          "a second from the same address and port in the same moment: over its limit, so no ECDH or ML-KEM is done");
      same(sendAll(limited, "10.0.0.1", 5001, begin(limited, "10.0.0.1", 5001, 51, NOW).a1(), NOW).size(), 3, "from another port, fine");

      SealedRelay.Limits few = new SealedRelay.Limits();
      few.mostSessions = 1;
      SealedRelay full = relay(few, new RelayCore.Limits());
      player(full, "10.0.0.1", 5000, 52);
      same(sendAll(full, "10.0.0.2", 6000, begin(full, "10.0.0.2", 6000, 53, NOW).a1(), NOW).size(), 0, "past the most sessions: refused");
      same(full.counts.refused[20], 1L, "refusal 20, too many sessions, at A1");
      same(full.sessions.size(), 1, "and the session already there wasn't ended to make room");
    });

    // ONE SOURCE'S SHARE (SealedRelay.java): what one address sends can't keep another from starting a handshake, and what it sends past
    // its share is never hashed. Added 2026-11-10 by Melanikus for AVPx Dedicated Server.
    test("one source's share: an address flooding A0 or made-up cookies can't stop another's handshake, and its excess isn't hashed", () -> {
      // A0s from one address, each from a port of its own, all in one moment: only the address's share is answered
      SealedRelay relay = relay();
      int answered = 0;

      for (int i = 0; i < 5000; i++) {
        byte[] id = new byte[8];
        id[0] = (byte) i;
        id[1] = (byte) (i >> 8);
        answered += relay.receive(CONTROL, "10.0.0.9", 1000 + i, a0(id), NOW).size();
      }

      same(answered, 100, "5,000 A0s from one address, from 5,000 ports, in one moment: its share, 100, answered");
      same(relay.counts.asked, 100L, "and only those 100 spent of everyone's 4,000");
      same(relay.receive(CONTROL, "10.0.0.10", 5000, a0(bytes(8, 1)), NOW).size(), 1, "and a second address's A0 is still answered");

      // From one address and port: its own share of A0s, 8 at once, and what it sends past that spends nothing of everyone's
      SealedRelay.Limits few = new SealedRelay.Limits();
      few.askRate = 0.001;
      few.askBurst = 10;
      SealedRelay small = relay(few, new RelayCore.Limits());
      int fromOnePort = 0;

      for (int i = 0; i < 20; i++) {
        fromOnePort += small.receive(CONTROL, "10.0.0.9", 1000, a0(bytes(8, i + 1)), NOW).size();
      }

      same(fromOnePort, 8, "20 A0s from one address and port in one moment: 8 answered, its share at once");
      same(small.receive(CONTROL, "10.0.0.11", 5000, a0(bytes(8, 99)), NOW).size(), 1,
          "and with everyone's share only 10, a second address is still answered: the 12 past the first's share took none of it");

      // A1s with made-up cookies: the address's share is hashed and refused (refusal 5), and the rest is dropped before any hashing
      SealedRelay hashed = relay();
      Begun real = begin(hashed, "10.0.0.20", 5000, 61, NOW);
      byte[] forged = Fragments.cut(Fragments.toRelay(), SealedRelay.A1, bytes(8, 7), bytes(16, 7), new byte[HandshakeA.A1_BYTES]).get(0);

      for (int i = 0; i < 1000; i++) {
        hashed.receive(CONTROL, "10.0.0.9", 1000 + i, forged, NOW);
      }

      same(hashed.counts.refused[5], 100L, "1,000 A1 fragments with made-up cookies from one address: only its share, 100, had its cookie hashed");
      same(sendAll(hashed, "10.0.0.20", 5000, real.a1(), NOW).size(), 3, "and the second address's handshake still gets its A2");
    });

    // CRYPTO.md section 17's per-address cap, which handshakes waiting for A3 count toward: without that, one address with cookies for
    // its own ports could fill the table with A1s it never finishes
    test("handshakes waiting for A3 count toward an address's most sessions; given up on after 10 s, they free their places", () -> {
      SealedRelay.Limits two = new SealedRelay.Limits();
      two.mostSessionsPerAddress = 2;
      SealedRelay relay = relay(two, new RelayCore.Limits());
      same(sendAll(relay, "10.0.0.5", 1, begin(relay, "10.0.0.5", 1, 60, NOW).a1(), NOW).size(), 3, "one A1, never finished: A2");
      same(sendAll(relay, "10.0.0.5", 2, begin(relay, "10.0.0.5", 2, 61, NOW).a1(), NOW).size(), 3, "a second: A2");
      same(sendAll(relay, "10.0.0.5", 3, begin(relay, "10.0.0.5", 3, 62, NOW).a1(), NOW).size(), 0,
          "a third from the same address, with two waiting for A3 and no session yet: refused");
      same(relay.counts.refused[20], 1L, "refusal 20");
      same(sendAll(relay, "10.0.0.6", 1, begin(relay, "10.0.0.6", 1, 63, NOW).a1(), NOW).size(), 3, "another address: its own count");
      relay.tick(NOW + 10000);
      same(sendAll(relay, "10.0.0.5", 4, begin(relay, "10.0.0.5", 4, 64, NOW + 10000).a1(), NOW + 10000).size(), 3,
          "10 s on, the two never finished are given up on, and their places are free");
    });

    test("time: A1 has 2 s to come whole; A2 is kept 10 s; a session nothing holds ends after 60 s quiet, and one a game holds stays", () -> {
      SealedRelay relay = relay();
      Begun slow = begin(relay, "10.0.0.1", 5000, 54, NOW);
      for (int i = 0; i < 4; i++) {
        relay.receive(CONTROL, "10.0.0.1", 5000, slow.a1().get(i), NOW);
      }

      relay.tick(NOW + 2000);
      same(relay.receive(CONTROL, "10.0.0.1", 5000, slow.a1().get(4), NOW + 2000).size(), 0, "the last fragment 2 s on: too late");
      same(relay.counts.refused[7], 1L, "refusal 7, not finished in time");

      Begun kept = begin(relay, "10.0.0.2", 6000, 55, NOW);
      List<Out> first = sendAll(relay, "10.0.0.2", 6000, kept.a1(), NOW);
      relay.tick(NOW + 10000);
      List<Out> later = sendAll(relay, "10.0.0.2", 6000, kept.a1(), NOW + 10000);
      ok(later.size() == 3 && !Arrays.equals(later.get(0).data(), first.get(0).data()), "10 s on, the A2 isn't kept: a new handshake");

      RelayCore.Limits longGames = new RelayCore.Limits();
      longGames.gameLifeMilliseconds = 1_000_000;
      // The 60 s rule by itself: the quiet session here never holds a game, which since 2026-12-02 also ends it 15 s after A3 (tested on
      // its own, with the open relay's caps), so that cap is set past this test's times
      SealedRelay.Limits noGameCapLater = new SealedRelay.Limits();
      noGameCapLater.gameWithinMilliseconds = 1_000_000;
      SealedRelay idle = relay(noGameCapLater, longGames);
      Player quiet = player(idle, "10.0.0.3", 7000, 56);
      Player hosting = player(idle, "10.0.0.4", 8000, 57);
      byte[] token = hosting.hear(hosting.say(idle, Message.of(Type.HOST_OPEN), NOW).get(0), NOW).secret();
      idle.tick(NOW + 59999);
      same(idle.sessions.size(), 2, "59.999 s quiet: both still there");
      idle.tick(NOW + 60000);
      same(idle.sessions.size(), 1, "60 s quiet: the one nothing holds has ended; the host's, which its game holds, stays");
      same(quiet.say(idle, Message.of(Type.HOST_OPEN), NOW + 60001).size(), 0, "the quiet player's session is gone: it needs a new handshake");
      hosting.say(idle, Message.of(Type.HOST_CLOSE).secret(token), NOW + 70000);
      idle.tick(NOW + 129999);
      same(idle.sessions.size(), 1, "its game closed at 70 s: still there at 129.999 s");
      idle.tick(NOW + 130000);
      same(idle.sessions.size(), 0, "and gone 60 s after its last message");
    });

    test("20,000 datagrams of junk, of every size and of version 2's shapes: none answered, and nothing ever throws", () -> {
      SealedRelay relay = relay();
      SeededRandom r = SeededRandom.of(77);
      int[] sizes = {0, 1, 4, 27, 28, 63, 64, 65, 103, 104, 105, 1199, 1200, 1201, 1500, 1501};
      int answers = 0;

      for (int i = 0; i < 20000; i++) {
        byte[] pick = r.next(4);
        int size = (pick[0] & 1) == 0 ? sizes[(pick[1] & 0xff) % sizes.length] : (((pick[1] & 0xff) << 8) | (pick[2] & 0xff)) % 1502;
        byte[] d = r.next(size);

        // Most of them look like version 2 at first: its magic, its version, and one of its kinds
        if (size >= 6 && (pick[3] & 3) != 0) {
          byte[] magic = (pick[3] & 4) == 0 ? Fragments.toRelay() : "AVPG".getBytes(StandardCharsets.US_ASCII);
          System.arraycopy(magic, 0, d, 0, 4);
          d[4] = 2;
          d[5] = (byte) new int[] {1, 3, 5, 32, 2, 4}[(pick[3] & 0xff) % 6];
        }

        int port = (pick[2] & 1) == 0 ? CONTROL : PORTS[0];
        answers += relay.receive(port, "10.0.0." + (pick[0] & 7), 1000 + (pick[1] & 0xff), d, NOW + i).size();
      }

      same(answers, 0, "none answered");
      same(relay.counts.dropped, 0L, "and nothing reached the relay's last catch: every one refused by a check");
    });

    test("a version 2 core takes no bare message, and a version 1 core takes no opened one", () -> {
      RelayCore sealed = RelayCore.sealed(CONTROL, PORTS, REGION, PASS_KEY, SeededRandom.of(8), new RelayCore.Limits(), NOW);
      byte[] open = Protocol.encode(Message.of(Type.HOST_OPEN));
      same(sealed.receive(CONTROL, "10.0.0.1", 5000, open, NOW).size(), 0, "a bare HOST_OPEN, to a version 2 core");
      same(sealed.fromSession(CONTROL, "10.0.0.1", 5000, null, open, NOW).size(), 0, "nor one opened under no session");
      same(sealed.fromSession(CONTROL, "10.0.0.1", 5000, new Object(), open, NOW).size(), 1, "one opened under a session: answered");

      RelayCore plain = new RelayCore(CONTROL, PORTS, REGION, PASS_KEY, SeededRandom.of(9), new RelayCore.Limits(), NOW);
      same(plain.fromSession(CONTROL, "10.0.0.1", 5000, new Object(), open, NOW).size(), 0, "a version 1 core takes nothing opened");
      same(plain.forward(PORTS[0], "10.0.0.1", 5000, gamePacket(1), NOW).size(), 0, "nor anything to pass on but through its own receive");
      same(plain.receive(CONTROL, "10.0.0.1", 5000, open, NOW).get(0).data().length, 64, "its own: a COOKIE, as version 1 has always done");
    });

    test("the relay's line of counts holds counts only: no address, port, id or key", () -> {
      SealedRelay relay = relay();
      player(relay, "10.0.0.1", 5000, 58);
      String line = relay.countsLine(NOW + 1000);
      ok(line.contains("version 2: 1 cookies asked, 1 handshakes started"), "it has version 2's counts: " + line);
      ok(!line.contains("10.0.0.1") && !line.contains("5000"), "and no address or port");
    });

    // AN OPEN RELAY (added 2026-12-02: it takes the key each player's game sends by itself, unless its ban list names it): a player
    // nobody approved, with a key made just now, comes in by itself. First what a relay that approves players does with two such
    // strangers today (the deployed one's rule: refusal 22, CRYPTO.md section 16, before any of A2's work); then the same two through an
    // open relay, as a whole game: both handshakes, the game opened and joined, both hellos, READY.
    test("a relay that approves players refuses two strangers nobody approved at A1: refusal 22, no A2, nothing kept", () -> {
      SealedRelay relay = new SealedRelay(CONTROL, PORTS, REGION, PASS_KEY, KEYS, TestApprovals.of(id -> false), SeededRandom.of(5),
          ScriptedRandom.seeded(6), new RelayCore.Limits(), new SealedRelay.Limits(), NOW);

      for (int seed = 70; seed <= 71; seed++) {
        Begun begun = begin(relay, "10.0.0." + seed, 5000, stranger(seed), seed, NOW);
        same(sendAll(relay, "10.0.0." + seed, 5000, begun.a1(), NOW).size(), 0, "stranger " + seed + "'s A1: no A2, and no answer at all");
      }

      same(relay.counts.refused[22], 2L, "refusal 22, once for each");
      same(relay.counts.finished, 0L, "and no handshake finished");
    });

    test("an open relay takes two strangers nobody approved, and the one hosts a game the other joins: no access code, no approval", () -> {
      SealedRelay relay = new SealedRelay(CONTROL, PORTS, REGION, PASS_KEY, KEYS, new OpenApprovals(), SeededRandom.of(5),
          ScriptedRandom.seeded(6), new RelayCore.Limits(), new SealedRelay.Limits(), NOW);
      Player host = new Player("10.0.0.72", 5000, handshakeAs(relay, "10.0.0.72", 5000, stranger(72), 72, NOW));
      Player joiner = new Player("10.0.0.73", 6000, handshakeAs(relay, "10.0.0.73", 6000, stranger(73), 73, NOW));
      same(relay.counts.finished, 2L, "both handshakes finished");
      same(relay.counts.refused[22], 0L, "with no refusal 22");

      Message hostOpened = host.hear(host.say(relay, Message.of(Type.HOST_OPEN), NOW).get(0), NOW);
      same(hostOpened.type(), Type.HOST_OPENED, "the first stranger hosts: HOST_OPENED");
      Message joinPort = joiner.hear(joiner.say(relay, Message.of(Type.JOIN).code(hostOpened.code()), NOW).get(0), NOW);
      same(joinPort.type(), Type.JOIN_PORT, "the second joins it: JOIN_PORT");
      int slot = joinPort.port();
      List<Out> told = joiner.say(relay, slot, 6001, Message.of(Type.JOINER_HELLO).secret(joinPort.secret()), NOW);
      same(host.hear(told.get(0), NOW).type(), Type.NEW_JOINER, "the joiner's hello: the host is told");
      List<Out> ready = host.say(relay, slot, 5001, Message.of(Type.HOST_HELLO).secret(hostOpened.secret()).port(slot), NOW);
      same(joiner.hear(ready.get(0), NOW).type(), Type.READY, "the host's hello: READY, to the joiner");
      List<Out> up = relay.receive(slot, "10.0.0.73", 6001, gamePacket(1), NOW);
      ok(up.size() == 1 && up.get(0).address().equals("10.0.0.72"), "and the games' own sealed packets go through, joiner to host");
    });

    // AN OPEN RELAY'S CAPS (2026-12-02; SealedRelay.java, THE CAPS AN OPEN RELAY NEEDS). Each with its cap made small, so a few
    // handshakes reach it; the starting numbers are the last test's. A network is an IPv4 address's /24 (Networks.java).
    test("open relay cap: sessions from one network; the next, from another address in that /24, is refused at A1 (20), and another "
        + "network still gets in", () -> {
      SealedRelay.Limits three = new SealedRelay.Limits();
      three.mostSessionsPerNetwork = 3;
      SealedRelay relay = openRelay(three);

      for (int i = 1; i <= 3; i++) {
        handshakeAs(relay, "203.0.113." + i, 5000, stranger(80 + i), 80 + i, NOW);
      }

      same(sendAll(relay, "203.0.113.4", 5000, begin(relay, "203.0.113.4", 5000, stranger(84), 84, NOW).a1(), NOW).size(), 0,
          "a fourth, from a fourth address in the same /24: no A2");
      same(relay.counts.refused[20], 1L, "refusal 20, as too many sessions");
      handshakeAs(relay, "198.51.100.1", 5000, stranger(85), 85, NOW);
      same(relay.sessions.size(), 4, "another network's handshake finishes");
      ok(relay.countsLine(NOW).contains("caps that held: 1 of sessions from one network"), "and the line of counts names the cap");
    });

    test("open relay cap: handshakes started from one network; past its share, an A1 gets no A2 and no ECDH or ML-KEM is done, and "
        + "another network still starts", () -> {
      SealedRelay.Limits slow = new SealedRelay.Limits();
      slow.networkStartRate = 0.001;
      slow.networkStartBurst = 2;
      SealedRelay relay = openRelay(slow);
      handshakeAs(relay, "203.0.113.1", 5000, stranger(86), 86, NOW);
      handshakeAs(relay, "203.0.113.2", 5000, stranger(87), 87, NOW);
      long before = relay.counts.overLimit;
      same(sendAll(relay, "203.0.113.3", 5000, begin(relay, "203.0.113.3", 5000, stranger(88), 88, NOW).a1(), NOW).size(), 0,
          "a third in the same moment, from a third address in the /24: no A2");
      same(relay.counts.overLimit, before + 1, "counted over a limit");
      same(relay.counts.started, 2L, "and only two handshakes were started");
      handshakeAs(relay, "198.51.100.1", 5000, stranger(89), 89, NOW);
      ok(relay.countsLine(NOW).contains("caps that held: 1 of handshakes started from one network"), "the line names the cap");
    });

    test("open relay cap: A1s being put together from one network; the next one's first fragment is dropped, and another network's "
        + "is taken", () -> {
      SealedRelay.Limits two = new SealedRelay.Limits();
      two.mostAssembliesPerNetwork = 2;
      SealedRelay relay = openRelay(two);
      List<Begun> begun = new ArrayList<>();

      for (int i = 1; i <= 3; i++) {
        begun.add(begin(relay, "203.0.113." + i, 5000, stranger(90 + i), 90 + i, NOW));
        relay.receive(CONTROL, "203.0.113." + i, 5000, begun.get(i - 1).a1().get(0), NOW);
      }

      ok(relay.countsLine(NOW).contains("caps that held: 1 of A1s being put together from one network"),
          "the third's first fragment: over the network's cap");
      same(sendAll(relay, "203.0.113.1", 5000, begun.get(0).a1().subList(1, 5), NOW).size(), 3, "the first comes whole: A2");
      same(sendAll(relay, "203.0.113.3", 5000, begun.get(2).a1().subList(1, 5), NOW).size(), 0,
          "the third, its first fragment dropped, never comes whole");
      same(sendAll(relay, "198.51.100.1", 5000, begin(relay, "198.51.100.1", 5000, stranger(94), 94, NOW).a1(), NOW).size(), 3,
          "another network's: A2");
    });

    test("open relay cap: sessions of one key, from anywhere; the next is refused at A1 (20) once A1's reading proves whose key it is, "
        + "and the key comes again once its sessions end", () -> {
      SealedRelay.Limits two = new SealedRelay.Limits();
      two.mostSessionsPerKey = 2;
      SealedRelay relay = openRelay(two);
      Identity one = stranger(95);
      handshakeAs(relay, "203.0.113.1", 5000, one, 95, NOW);
      handshakeAs(relay, "198.51.100.1", 5000, one, 96, NOW);
      same(sendAll(relay, "192.0.2.1", 5000, begin(relay, "192.0.2.1", 5000, one, 97, NOW).a1(), NOW).size(), 0,
          "a third session of the same key, from a third network: no A2");
      same(relay.counts.refused[20], 1L, "refusal 20, as too many sessions");
      handshakeAs(relay, "192.0.2.1", 5001, stranger(98), 98, NOW);
      same(relay.sessions.size(), 3, "another key from that address gets in");
      ok(relay.countsLine(NOW).contains("caps that held: 1 of sessions of one key"), "and the line names the cap");
      relay.tick(NOW + 15000);
      same(relay.sessions.size(), 0, "(their sessions end, having held no game)");
      handshakeAs(relay, "192.0.2.1", 5000, one, 99, NOW + 15000);
      same(relay.sessions.size(), 1, "then the key comes again");
    });

    test("open relay cap: a session that holds no game and no joiner's port 15 s after A3 ends, whatever it sends; a host's and a "
        + "joiner's stay", () -> {
      SealedRelay relay = openRelay(new SealedRelay.Limits());
      Player idle = new Player("203.0.113.1", 5000, handshakeAs(relay, "203.0.113.1", 5000, stranger(100), 100, NOW));
      Player host = new Player("198.51.100.1", 5000, handshakeAs(relay, "198.51.100.1", 5000, stranger(101), 101, NOW));
      Player joiner = new Player("192.0.2.1", 6000, handshakeAs(relay, "192.0.2.1", 6000, stranger(102), 102, NOW));
      Message opened = host.hear(host.say(relay, Message.of(Type.HOST_OPEN), NOW).get(0), NOW);
      Message port = joiner.hear(joiner.say(relay, Message.of(Type.JOIN).code(opened.code()), NOW).get(0), NOW);
      joiner.say(relay, port.port(), 6001, Message.of(Type.JOINER_HELLO).secret(port.secret()), NOW);
      relay.tick(NOW + 1000);
      idle.say(relay, Message.of(Type.ECHO), NOW + 10000);
      relay.tick(NOW + 14999);
      same(relay.sessions.size(), 3, "14.999 s after A3: all three");
      relay.tick(NOW + 15000);
      same(relay.sessions.size(), 2, "15 s: the one that held nothing has ended, though it sent a message 5 s ago; the host's and the "
          + "joiner's stay");
      same(idle.say(relay, Message.of(Type.HOST_OPEN), NOW + 15001).size(), 0, "its session is gone: it needs a new handshake");
      ok(relay.countsLine(NOW + 15001).contains("caps that held: 1 of sessions that held no game in time"), "the line names the cap");
    });

    test("open relay caps: their starting numbers", () -> {
      SealedRelay.Limits l = new SealedRelay.Limits();
      same(l.mostAssembliesPerNetwork, 64, "A1s being put together from one network: 64");
      same(l.networkStartRate, 20.0, "handshakes started from one network: 20 a second");
      same(l.networkStartBurst, 40.0, "and 40 at once");
      same(l.mostSessionsPerNetwork, 256, "sessions from one network: 256");
      same(l.mostSessionsPerKey, 8, "sessions of one key: 8");
      same(l.gameWithinMilliseconds, 15000L, "a game within 15 s of A3");
      same(new RelayCore.Limits().mostGamesPerNetwork, 16, "games from one network on one relay: 16");
    });

    // A PER-SERVER ALIAS (added 2026-12-02): a key that trips a cap is logged only as an HMAC of it with the
    // server's own secret, which the ban list takes; nothing is written about a fair player, and nobody can follow a player across
    // servers. SealedRelay.tripped is the one place that names anyone.
    test("a fair game through an open relay writes no id, no fingerprint and no alias: not in a turn's lines, nor the line of counts",
        () -> {
      Alias alias = new Alias(bytes(32, 0x6c));
      SealedRelay relay = new SealedRelay(CONTROL, PORTS, REGION, PASS_KEY, KEYS, new OpenApprovals(alias), SeededRandom.of(5),
          ScriptedRandom.seeded(6), new RelayCore.Limits(), new SealedRelay.Limits(), NOW);
      Identity hostKey = stranger(110);
      Identity joinerKey = stranger(111);
      Player host = new Player("198.51.100.1", 5000, handshakeAs(relay, "198.51.100.1", 5000, hostKey, 110, NOW));
      Player joiner = new Player("203.0.113.1", 6000, handshakeAs(relay, "203.0.113.1", 6000, joinerKey, 111, NOW));
      Message opened = host.hear(host.say(relay, Message.of(Type.HOST_OPEN), NOW).get(0), NOW);
      Message port = joiner.hear(joiner.say(relay, Message.of(Type.JOIN).code(opened.code()), NOW).get(0), NOW);
      joiner.say(relay, port.port(), 6001, Message.of(Type.JOINER_HELLO).secret(port.secret()), NOW);
      host.say(relay, port.port(), 5001, Message.of(Type.HOST_HELLO).secret(opened.secret()).port(port.port()), NOW);
      relay.receive(port.port(), "203.0.113.1", 6001, gamePacket(1), NOW);
      List<String> written = new ArrayList<>();

      for (long t = NOW; t <= NOW + 120_000; t += 1000) {
        written.addAll(relay.tick(t));
      }

      written.add(relay.countsLine(NOW + 120_000));
      ok(written.size() >= 2, "(a turn's line of counts was written, and the last one)");

      for (Identity who : List.of(hostKey, joinerKey)) {
        String id = Identity.idHex(who.p384Public(), who.kemPublic());

        for (String line : written) {
          ok(!line.contains(id.substring(0, 32)) && !line.contains(alias.of(id)) && !line.contains(Alias.PREFIX),
              "no id, fingerprint or alias in: " + line);
        }
      }
    });

    test("a key that trips the cap on its sessions is named once, by its alias on this server, which the ban list takes: the key is "
        + "then refused at A1 and its session ended", () -> {
      Alias alias = new Alias(bytes(32, 0x6c));
      OpenApprovals approvals = new OpenApprovals(alias);
      SealedRelay.Limits one = new SealedRelay.Limits();
      one.mostSessionsPerKey = 1;
      SealedRelay relay = new SealedRelay(CONTROL, PORTS, REGION, PASS_KEY, KEYS, approvals, SeededRandom.of(5), ScriptedRandom.seeded(6),
          new RelayCore.Limits(), one, NOW);
      Identity flooder = stranger(112);
      String id = Identity.idHex(flooder.p384Public(), flooder.kemPublic());
      Player player = new Player("198.51.100.1", 5000, handshakeAs(relay, "198.51.100.1", 5000, flooder, 112, NOW));
      player.say(relay, Message.of(Type.HOST_OPEN), NOW);

      for (int i = 1; i <= 2; i++) {
        same(sendAll(relay, "203.0.113." + i, 5000, begin(relay, "203.0.113." + i, 5000, flooder, 112 + i, NOW).a1(), NOW).size(), 0,
            "a second session of the key: refused");
      }

      List<String> lines = relay.tick(NOW + 1000);
      same(lines, List.of("version 2: the cap on sessions of one key held for " + alias.of(id) + " (an alias on this server only: the "
          + "ban list takes it)"), "named once, by its alias, though it tripped twice");
      ok(!String.join(" ", lines).contains(id.substring(0, 32)), "and never by its key");

      approvals.banned(Set.of(alias.of(id)));
      relay.tick(NOW + 2000);
      same(relay.counts.revoked, 1L, "the ban by alias ends the key's session, with its game");
      same(sendAll(relay, "192.0.2.1", 5000, begin(relay, "192.0.2.1", 5000, flooder, 115, NOW + 2000).a1(), NOW + 2000).size(), 0,
          "and its A1 is refused");
      same(relay.counts.refused[22], 1L, "refusal 22, as a banned key's");
    });

    test("one key has one alias on one server and another on a server with another secret; the line names at most 20 a minute, then "
        + "how many more", () -> {
      byte[] secret = bytes(32, 0x6c);
      String id = Identity.idHex(stranger(113).p384Public(), stranger(113).kemPublic());
      same(new Alias(secret).of(id), new Alias(secret.clone()).of(id), "the same secret: the same alias, every time");
      notSame(new Alias(secret).of(id), new Alias(bytes(32, 0x6d)).of(id), "another server's secret: another alias");
      ok(Alias.isAlias(new Alias(secret).of(id)), "written alias- and 32 hex digits");
      ok(!new Alias(secret).of(id).contains(id.substring(0, 8)), "with nothing of the key in it");

      SealedRelay.Limits none = new SealedRelay.Limits();
      none.mostSessionsPerKey = 0;
      SealedRelay relay = new SealedRelay(CONTROL, PORTS, REGION, PASS_KEY, KEYS, new OpenApprovals(new Alias(secret)), SeededRandom.of(5),
          ScriptedRandom.seeded(6), new RelayCore.Limits(), none, NOW);

      for (int i = 1; i <= SealedRelay.MOST_NAMED_A_MINUTE + 2; i++) {
        sendAll(relay, "10." + i + ".0.1", 5000, begin(relay, "10." + i + ".0.1", 5000, stranger(120 + i), 120 + i, NOW).a1(), NOW);
      }

      same(relay.tick(NOW + 1000).size(), SealedRelay.MOST_NAMED_A_MINUTE, "22 keys over the cap: 20 named");
      ok(relay.countsLine(NOW + 1000).contains("22 of sessions of one key (2 more not named, past 20 a minute)"),
          "and the line of counts says how many more");
    });

    // A review's finding (2026-12-03): an alias made again for each session, for each alias banned, held the relay's one thread for minutes
    // at the ban list's own bound. Here the bound, 10,000 aliases banned at once, against 10,000 sessions held (each its own key, none of
    // them banned: the sessions stand in for players, with no channel, as none is ended): the turn's revokes make one alias a player.
    test("a ban list at its bound, 10,000 aliases at once, against 10,000 sessions: the turn's revokes finish in seconds, not minutes",
        () -> {
      Alias alias = new Alias(bytes(32, 0x6c));
      OpenApprovals approvals = new OpenApprovals(alias);
      SealedRelay relay = new SealedRelay(CONTROL, PORTS, REGION, PASS_KEY, KEYS, approvals, SeededRandom.of(5), ScriptedRandom.seeded(6),
          new RelayCore.Limits(), new SealedRelay.Limits(), NOW);
      int bound = 10_000;

      for (int i = 0; i < bound; i++) {
        relay.sessions.put("held" + i, new SealedRelay.Session(null, "held" + i, String.format("%096x", i + 1L), "10.0.0.1", 1000 + i, NOW));
      }

      Set<String> banned = new HashSet<>();

      for (int i = 0; i < bound; i++) {
        banned.add(alias.of(String.format("%096x", i + 1_000_000L)));
      }

      approvals.banned(banned);
      long started = System.nanoTime();
      relay.takeRevokes();
      long took = (System.nanoTime() - started) / 1_000_000;
      ok(took < 5000, "10,000 aliases against 10,000 sessions: " + took + " ms, under 5 s");
      same(relay.sessions.size(), bound, "and none of those players was banned, so every session stays");
    });

    // The ban list is what's left of approval on an open relay: a key can still be banned
    test("an open relay's ban: a banned key is refused at A1 (refusal 22), and a key banned while playing is ended at the next turn",
        () -> {
      OpenApprovals approvals = new OpenApprovals();
      SealedRelay relay = new SealedRelay(CONTROL, PORTS, REGION, PASS_KEY, KEYS, approvals, SeededRandom.of(5), ScriptedRandom.seeded(6),
          new RelayCore.Limits(), new SealedRelay.Limits(), NOW);
      Identity playing = stranger(74);
      Player player = new Player("10.0.0.74", 5000, handshakeAs(relay, "10.0.0.74", 5000, playing, 74, NOW));
      same(player.hear(player.say(relay, Message.of(Type.HOST_OPEN), NOW).get(0), NOW).type(), Type.HOST_OPENED, "a stranger hosts");

      Identity banned = stranger(75);
      approvals.banned(Set.of(fingerprintOf(playing), fingerprintOf(banned)));
      relay.tick(NOW);
      same(relay.counts.revoked, 1L, "the player banned while playing is ended at the next turn, with what they held");
      same(player.say(relay, Message.of(Type.HOST_OPEN), NOW).size(), 0, "and their session answers nothing more");

      Begun begun = begin(relay, "10.0.0.75", 5000, banned, 75, NOW);
      same(sendAll(relay, "10.0.0.75", 5000, begun.a1(), NOW).size(), 0, "a banned key's A1: no A2, no answer");
      same(relay.counts.refused[22], 1L, "refusal 22, as a key a relay that approves players hasn't approved");

      approvals.banned(Set.of());
      Player back = new Player("10.0.0.75", 5001, handshakeAs(relay, "10.0.0.75", 5001, banned, 76, NOW));
      same(back.hear(back.say(relay, Message.of(Type.HOST_OPEN), NOW).get(0), NOW).type(), Type.HOST_OPENED,
          "a key taken off the list comes in again");
    });

    // ----- A relay that asks for a password (a server for friends only; CRYPTO.md section 7)

    test("a password relay: HOST_OPEN before the password is dropped (25), the PASSWORD has no answer, and once checked right HOST_OPEN passes",
        () -> {
          SealedRelay relay = relay();
          PasswordChecks checks = passwordChecks();
          checks.start(line -> { }, () -> { });
          relay.usePassword(checks);

          try {
            Player host = player(relay, "10.0.0.80", 5000, 80);
            same(host.say(relay, Message.of(Type.HOST_OPEN), NOW).size(), 0, "HOST_OPEN before any password: no answer");
            same(relay.counts.refused[25], 1L, "refusal 25");
            same(host.sayRaw(relay, passwordMessage(RELAY_PASSWORD), NOW).size(), 0, "the PASSWORD itself is never answered");
            same(host.say(relay, Message.of(Type.HOST_OPEN), NOW).size(), 0, "while it's being checked, HOST_OPEN is still dropped");
            settle(relay, 0);
            same(relay.counts.passwordsRight, 1L, "checked: right, at a turn");
            List<Out> opened = host.say(relay, Message.of(Type.HOST_OPEN), NOW);
            ok(opened.size() == 1 && host.hear(opened.get(0), NOW).type() == Type.HOST_OPENED, "and HOST_OPEN is answered now");
          } finally {
            checks.stop();
          }
        });

    test("a password relay: a wrong password ends the session at the turn its check is taken (24), answering nothing", () -> {
      SealedRelay relay = relay();
      PasswordChecks checks = passwordChecks();
      checks.start(line -> { }, () -> { });
      relay.usePassword(checks);

      try {
        Player host = player(relay, "10.0.0.81", 5000, 81);
        same(host.sayRaw(relay, passwordMessage("twelve chars plut"), NOW).size(), 0, "no answer");
        settle(relay, 0);
        same(relay.counts.refused[24], 1L, "refusal 24, the wrong password");
        long before = relay.counts.noSession;
        same(host.say(relay, Message.of(Type.HOST_OPEN), NOW).size(), 0, "its session is gone");
        same(relay.counts.noSession, before + 1, "counted as a message with no session, as for any session ended");
      } finally {
        checks.stop();
      }
    });

    test("a password relay: a joiner's JOIN before its password is dropped (25) too; once right, it joins", () -> {
      SealedRelay relay = relay();
      PasswordChecks checks = passwordChecks();
      checks.start(line -> { }, () -> { });
      relay.usePassword(checks);

      try {
        Player host = player(relay, "10.0.0.82", 5000, 82);
        host.sayRaw(relay, passwordMessage(RELAY_PASSWORD), NOW);
        settle(relay, 0);
        Message opened = host.hear(host.say(relay, Message.of(Type.HOST_OPEN), NOW).get(0), NOW);
        Player joiner = player(relay, "10.0.0.83", 6000, 83);
        same(joiner.say(relay, Message.of(Type.JOIN).code(opened.code()), NOW).size(), 0, "JOIN before any password: no answer");
        same(relay.counts.refused[25], 1L, "refusal 25");
        joiner.sayRaw(relay, passwordMessage(RELAY_PASSWORD), NOW);
        settle(relay, 1);
        List<Out> joined = joiner.say(relay, Message.of(Type.JOIN).code(opened.code()), NOW);
        ok(joined.size() == 1 && joiner.hear(joined.get(0), NOW).type() == Type.JOIN_PORT, "JOIN_PORT once the password is right");
      } finally {
        checks.stop();
      }
    });

    test("a PASSWORD the relay won't take is dropped (27): malformed, a second in one session, on a joiner's port, or to a relay with none",
        () -> {
          SealedRelay none = relay();
          Player anyone = player(none, "10.0.0.84", 5000, 84);
          same(anyone.sayRaw(none, passwordMessage(RELAY_PASSWORD), NOW).size(), 0, "a relay with no password: dropped");
          same(none.counts.refused[27], 1L, "refusal 27");
          ok(anyone.say(none, Message.of(Type.HOST_OPEN), NOW).size() == 1, "and a relay with no password asks for none: HOST_OPEN as ever");

          SealedRelay relay = relay();
          PasswordChecks checks = passwordChecks();
          relay.usePassword(checks);
          Player host = player(relay, "10.0.0.85", 5000, 85);
          byte[] tab = passwordMessage(RELAY_PASSWORD);
          tab[10] = 9;
          same(host.sayRaw(relay, tab, NOW).size(), 0, "a guess with a tab in it: not a PASSWORD message");
          same(relay.counts.refused[27], 1L, "refusal 27");
          host.sayRaw(relay, passwordMessage(RELAY_PASSWORD), NOW);
          same(checks.waiting(), 1, "a well-formed one is handed to the checks");
          host.sayRaw(relay, passwordMessage(RELAY_PASSWORD), NOW);
          same(relay.counts.refused[27], 2L, "a second in the same session: refusal 27");
          same(checks.waiting(), 1, "and it isn't checked: one guess a session");
          long before = relay.counts.refused[27] + relay.counts.refused[19];
          same(relay.receive(PORTS[0], host.address(), 5001, host.channel().seal(passwordMessage(RELAY_PASSWORD), NOW), NOW).size(), 0,
              "one sent to a joiner's port: no answer");
          same(relay.counts.refused[27] + relay.counts.refused[19], before + 1, "refused there (27, or 19, a joiner's port's own)");
          same(checks.waiting(), 1, "and not checked");
        });

    test("a password relay's limits (26, the session ended): 3 guesses a minute from one address, 3 from one key, and the checks' queue",
        () -> {
          SealedRelay relay = relay();
          PasswordChecks checks = passwordChecks();   // not started: guesses wait, so the limits alone decide
          relay.usePassword(checks);

          for (int i = 0; i < 3; i++) {
            player(relay, "10.0.0.86", 5000 + i, 860 + i).sayRaw(relay, passwordMessage(RELAY_PASSWORD), NOW);
          }

          same(checks.waiting(), 3, "three from one address: all taken");
          Player fourth = player(relay, "10.0.0.86", 5003, 863);
          fourth.sayRaw(relay, passwordMessage(RELAY_PASSWORD), NOW);
          same(relay.counts.refused[26], 1L, "the fourth from that address in the minute: refusal 26");
          same(fourth.say(relay, Message.of(Type.HOST_OPEN), NOW).size(), 0, "and its session is ended");

          SealedRelay byKey = relay();
          PasswordChecks keyChecks = passwordChecks();
          byKey.usePassword(keyChecks);

          for (int i = 0; i < 3; i++) {
            new Player("10.0.1." + i, 5000, handshakeAs(byKey, "10.0.1." + i, 5000, identity(870), 870 + i, NOW)).sayRaw(byKey, passwordMessage(RELAY_PASSWORD),
                NOW);
          }

          same(keyChecks.waiting(), 3, "one key from three addresses: three taken");
          new Player("10.0.1.9", 5000, handshakeAs(byKey, "10.0.1.9", 5000, identity(870), 879, NOW)).sayRaw(byKey, passwordMessage(RELAY_PASSWORD), NOW);
          same(byKey.counts.refused[26], 1L, "the same key's fourth, from yet another address: refusal 26");

          SealedRelay.Limits roomy = new SealedRelay.Limits();
          roomy.guessBurst = 100;
          roomy.keyGuessBurst = 100;
          roomy.everyoneGuessBurst = 100;
          SealedRelay queued = relay(roomy, new RelayCore.Limits());
          PasswordChecks queue = passwordChecks();
          queued.usePassword(queue);

          for (int i = 0; i < PasswordChecks.MOST_WAITING; i++) {
            player(queued, "10.0.2." + i, 5000, 880 + i).sayRaw(queued, passwordMessage(RELAY_PASSWORD), NOW);
          }

          same(queue.waiting(), PasswordChecks.MOST_WAITING, "eight waiting: all taken");
          player(queued, "10.0.2.9", 5000, 889).sayRaw(queued, passwordMessage(RELAY_PASSWORD), NOW);
          same(queued.counts.refused[26], 1L, "a ninth while eight wait: refusal 26");
        });

    test("a password relay's limit on one network (an IPv4 /24): twelve wrong guesses a minute, each from its own address and key, "
        + "then the next from that /24 is refused (26), naming nobody; right ones are given back; another network still guesses", () -> {
      Alias alias = new Alias(bytes(32, 0x6c));
      SealedRelay.Limits roomy = new SealedRelay.Limits();
      roomy.everyoneGuessBurst = 100;
      SealedRelay relay = new SealedRelay(CONTROL, PORTS, REGION, PASS_KEY, KEYS, new OpenApprovals(alias), SeededRandom.of(5),
          ScriptedRandom.seeded(6), new RelayCore.Limits(), roomy, NOW);
      PasswordChecks checks = passwordChecks();
      checks.start(line -> { }, () -> { });
      relay.usePassword(checks);

      try {
        for (int i = 0; i < 13; i++) {
          new Player("10.0.13." + i, 5000, handshakeAs(relay, "10.0.13." + i, 5000, stranger(1000 + i), 1000 + i, NOW))
              .sayRaw(relay, passwordMessage(RELAY_PASSWORD), NOW);
          settle(relay, i);
        }

        same(relay.counts.passwordsRight, 13L, "thirteen right ones from one /24, each its own address and key: all in, each given back");

        for (int i = 0; i < 12; i++) {
          new Player("10.0.14." + i, 5000, handshakeAs(relay, "10.0.14." + i, 5000, stranger(1100 + i), 1100 + i, NOW))
              .sayRaw(relay, passwordMessage("twelve chars plut"), NOW);
          settle(relay, 13 + i);
        }

        same(relay.counts.refused[24], 12L, "twelve wrong ones from another /24, each its own address and key: each checked");
        Identity thirteenth = stranger(1112);
        new Player("10.0.14.12", 5000, handshakeAs(relay, "10.0.14.12", 5000, thirteenth, 1112, NOW)).sayRaw(relay,
            passwordMessage(RELAY_PASSWORD), NOW);
        same(relay.counts.refused[26], 1L, "the thirteenth from that /24, from its own address and key: refusal 26");
        same(relay.counts.tripped[SealedRelay.Cap.GUESSES_PER_NETWORK.ordinal()], 1L, "counted as the network's limit");
        String id = Identity.idHex(thirteenth.p384Public(), thirteenth.kemPublic());
        ok(relay.tick(NOW).stream().noneMatch(line -> line.contains(alias.of(id))), "and nobody is named for it");
        new Player("10.0.15.1", 5000, handshakeAs(relay, "10.0.15.1", 5000, stranger(1120), 1120, NOW)).sayRaw(relay,
            passwordMessage(RELAY_PASSWORD), NOW);
        same(relay.counts.refused[26], 1L, "another network still guesses");
      } finally {
        checks.stop();
      }
    });

    test("a password relay's limit on everyone: past the burst, a guess from a new address and key is refused too (26)", () -> {
      SealedRelay.Limits tight = new SealedRelay.Limits();
      tight.everyoneGuessBurst = 2;
      tight.everyoneGuessRate = 0.001;
      SealedRelay relay = relay(tight, new RelayCore.Limits());
      PasswordChecks checks = passwordChecks();
      relay.usePassword(checks);

      for (int i = 0; i < 2; i++) {
        player(relay, "10.0.3." + i, 5000, 890 + i).sayRaw(relay, passwordMessage(RELAY_PASSWORD), NOW);
      }

      same(checks.waiting(), 2, "two: the burst");
      player(relay, "10.0.3.9", 5000, 899).sayRaw(relay, passwordMessage(RELAY_PASSWORD), NOW);
      same(relay.counts.refused[26], 1L, "a third, from its own address and key: refusal 26, everyone's limit");
    });

    test("a guess over a limit (26) is counted by its limit's name; only a key over its own limit is named, by its alias, never one over "
        + "an address's or everyone's, which a fair friend can meet (tripped)", () -> {
      Alias alias = new Alias(bytes(32, 0x6c));
      SealedRelay.Limits roomy = new SealedRelay.Limits();
      roomy.everyoneGuessBurst = 100;
      SealedRelay relay = new SealedRelay(CONTROL, PORTS, REGION, PASS_KEY, KEYS, new OpenApprovals(alias), SeededRandom.of(5),
          ScriptedRandom.seeded(6), new RelayCore.Limits(), roomy, NOW);
      relay.usePassword(passwordChecks());   // not started: guesses wait, so the limits alone decide

      // One key from four addresses: its fourth is over the key's own limit
      Identity guesser = stranger(950);

      for (int i = 0; i < 4; i++) {
        new Player("10.0.8." + i, 5000, handshakeAs(relay, "10.0.8." + i, 5000, guesser, 950 + i, NOW)).sayRaw(relay,
            passwordMessage(RELAY_PASSWORD), NOW);
      }

      same(relay.counts.tripped[SealedRelay.Cap.GUESSES_PER_KEY.ordinal()], 1L, "the key's fourth: its own limit held");
      String guesserId = Identity.idHex(guesser.p384Public(), guesser.kemPublic());
      List<String> lines = relay.tick(NOW);
      ok(lines.stream().anyMatch(line -> line.contains(alias.of(guesserId))), "and it is named, by its alias: " + lines);
      ok(lines.stream().noneMatch(line -> line.contains(guesserId.substring(0, 32))), "never by its id");

      // Three keys from one address spend its limit; a fourth key from it is refused, counted, and not named. On a relay of its own, so the
      // checks' queue (PasswordChecks.MOST_WAITING, 4) holds this part's three waiting guesses and not the part above's too (modified
      // 2026-12-03: the queue went from 8 to 4)
      SealedRelay byAddress = new SealedRelay(CONTROL, PORTS, REGION, PASS_KEY, KEYS, new OpenApprovals(alias), SeededRandom.of(5),
          ScriptedRandom.seeded(6), new RelayCore.Limits(), roomy, NOW);
      byAddress.usePassword(passwordChecks());

      for (int i = 0; i < 3; i++) {
        new Player("10.0.9.1", 5000 + i, handshakeAs(byAddress, "10.0.9.1", 5000 + i, stranger(960 + i), 960 + i, NOW)).sayRaw(byAddress,
            passwordMessage(RELAY_PASSWORD), NOW);
      }

      Identity friend = stranger(963);
      new Player("10.0.9.1", 5003, handshakeAs(byAddress, "10.0.9.1", 5003, friend, 963, NOW)).sayRaw(byAddress,
          passwordMessage(RELAY_PASSWORD), NOW);
      same(byAddress.counts.tripped[SealedRelay.Cap.GUESSES_PER_ADDRESS.ordinal()], 1L, "the address's fourth: its limit held");
      String friendId = Identity.idHex(friend.p384Public(), friend.kemPublic());
      ok(byAddress.tick(NOW).stream().noneMatch(line -> line.contains(alias.of(friendId))), "and the key that met it isn't named");

      // Everyone's limit: the second guess, from its own address and key, is refused, counted, and not named
      SealedRelay.Limits tight = new SealedRelay.Limits();
      tight.everyoneGuessBurst = 1;
      tight.everyoneGuessRate = 0.001;
      SealedRelay capped = new SealedRelay(CONTROL, PORTS, REGION, PASS_KEY, KEYS, new OpenApprovals(alias), SeededRandom.of(5),
          ScriptedRandom.seeded(6), new RelayCore.Limits(), tight, NOW);
      capped.usePassword(passwordChecks());
      new Player("10.0.10.1", 5000, handshakeAs(capped, "10.0.10.1", 5000, stranger(970), 970, NOW)).sayRaw(capped,
          passwordMessage(RELAY_PASSWORD), NOW);
      Identity late = stranger(971);
      new Player("10.0.10.2", 5000, handshakeAs(capped, "10.0.10.2", 5000, late, 971, NOW)).sayRaw(capped, passwordMessage(RELAY_PASSWORD),
          NOW);
      same(capped.counts.tripped[SealedRelay.Cap.GUESSES_FROM_EVERYONE.ordinal()], 1L, "everyone's limit held");
      String lateId = Identity.idHex(late.p384Public(), late.kemPublic());
      ok(capped.tick(NOW).stream().noneMatch(line -> line.contains(alias.of(lateId))), "and the key that met it isn't named");
      same(relay.counts.refused[26] + byAddress.counts.refused[26] + capped.counts.refused[26], 3L, "each still refusal 26, its session ended");
    });

    // The limits on one address and one key are for guessing, so a RIGHT password gives its guess back to both, once
    // its check says so; only wrong guesses spend them. Everyone's limit and the checks' queue still count every guess (the CPU)
    test("a RIGHT password gives its address's guess back: four friends behind one address all come in within the minute; three "
        + "WRONG ones from an address spend its three, and a fourth from it is refused (26)", () -> {
      SealedRelay.Limits roomy = new SealedRelay.Limits();
      roomy.everyoneGuessBurst = 100;
      SealedRelay relay = relay(roomy, new RelayCore.Limits());
      PasswordChecks checks = passwordChecks();
      checks.start(line -> { }, () -> { });
      relay.usePassword(checks);

      try {
        for (int i = 0; i < 4; i++) {
          player(relay, "10.0.4.1", 5000 + i, 900 + i).sayRaw(relay, passwordMessage(RELAY_PASSWORD), NOW);
          settle(relay, i);
        }

        same(relay.counts.passwordsRight, 4L, "four friends behind one address, one after another: all four right, all in");
        same(relay.counts.refused[26], 0L, "none of them over a limit");

        for (int i = 0; i < 3; i++) {
          player(relay, "10.0.4.2", 5000 + i, 910 + i).sayRaw(relay, passwordMessage("twelve chars plut"), NOW);
          settle(relay, 4 + i);
        }

        same(relay.counts.refused[24], 3L, "three wrong ones from another address: each checked, each session ended");
        player(relay, "10.0.4.2", 5003, 913).sayRaw(relay, passwordMessage(RELAY_PASSWORD), NOW);
        same(relay.counts.refused[26], 1L, "a fourth from that address in the minute, even a right one: refusal 26, the wrong ones spent it");
      } finally {
        checks.stop();
      }
    });

    test("a RIGHT password gives its key's guess back too, wherever it comes from; and every guess, right or wrong, still spends "
        + "everyone's limit (26 past it)", () -> {
      SealedRelay.Limits roomy = new SealedRelay.Limits();
      roomy.everyoneGuessBurst = 100;
      SealedRelay relay = relay(roomy, new RelayCore.Limits());
      PasswordChecks checks = passwordChecks();
      checks.start(line -> { }, () -> { });
      relay.usePassword(checks);

      SealedRelay.Limits tight = new SealedRelay.Limits();
      tight.everyoneGuessBurst = 2;
      tight.everyoneGuessRate = 0.001;
      SealedRelay capped = relay(tight, new RelayCore.Limits());
      PasswordChecks cappedChecks = passwordChecks();
      cappedChecks.start(line -> { }, () -> { });
      capped.usePassword(cappedChecks);

      try {
        for (int i = 0; i < 4; i++) {
          new Player("10.0.5." + i, 5000, handshakeAs(relay, "10.0.5." + i, 5000, identity(920), 920 + i, NOW))
              .sayRaw(relay, passwordMessage(RELAY_PASSWORD), NOW);
          settle(relay, i);
        }

        same(relay.counts.passwordsRight, 4L, "one key, right four times from four addresses: all four in");

        for (int i = 0; i < 3; i++) {
          new Player("10.0.6." + i, 5000, handshakeAs(relay, "10.0.6." + i, 5000, identity(920), 930 + i, NOW))
              .sayRaw(relay, passwordMessage("twelve chars plut"), NOW);
          settle(relay, 4 + i);
        }

        same(relay.counts.refused[24], 3L, "the same key wrong three times: each checked");
        new Player("10.0.6.9", 5000, handshakeAs(relay, "10.0.6.9", 5000, identity(920), 939, NOW))
            .sayRaw(relay, passwordMessage(RELAY_PASSWORD), NOW);
        same(relay.counts.refused[26], 1L, "its fourth in the minute, from yet another address: refusal 26");

        for (int i = 0; i < 2; i++) {
          player(capped, "10.0.7." + i, 5000, 940 + i).sayRaw(capped, passwordMessage(RELAY_PASSWORD), NOW);
          settle(capped, i);
        }

        same(capped.counts.passwordsRight, 2L, "two right ones: everyone's burst");
        player(capped, "10.0.7.9", 5000, 949).sayRaw(capped, passwordMessage(RELAY_PASSWORD), NOW);
        same(capped.counts.refused[26], 1L, "a third, right, from its own address and key: refusal 26, everyone's limit gives nothing back");
      } finally {
        checks.stop();
        cappedChecks.stop();
      }
    });
  }
}
