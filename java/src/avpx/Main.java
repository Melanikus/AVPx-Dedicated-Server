package avpx;

import avpx.access.AccessAnswers;
import avpx.access.AccessStore;
import avpx.access.BanList;
import avpx.list.ListServer;
import avpx.list.Listings;
import avpx.relay.RandomBytes;
import avpx.relay.Relay;
import avpx.relay.RelayCore;
import avpx.relay.RelaySockets;
import avpx.v2.Alias;
import avpx.v2.Approvals;
import avpx.v2.OpenApprovals;
import avpx.v2.PasswordChecks;
import avpx.v2.SealedRelay;
import java.io.IOException;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

// AVPx Dedicated Server: a relay, and the list if the settings say so, started together. Written 2026-11-08 by Melanikus for AVPx
// Dedicated Server, from main.js.
//
//   java -jar avpx-server.jar
//
// It reads its settings from SETTINGS, always that one file (Settings.java says what it holds), so nothing given to it when it starts
// can point it at any other file. Every machine runs the same code: a relay for its region, and, on the one machine whose settings have
// a "list", the list too. The list never asks the relay anything, even on the same machine: it checks each room's pass with the relay's
// key (Pass.java), just as it would for a relay in another country. The server stops when the machine asks it to (systemd's stop, or
// Ctrl+C): Java runs the stop below, which closes every port.
public final class Main {
  private Main() {
  }

  // Where the settings are, as deploy/README.md puts them: readable only by root and the server's own user
  static final Path SETTINGS = Path.of("/etc/avpx/settings.json");

  public static void main(String[] args) {
    int code = run(args);

    // 0 is the server stopped as asked; anything else, it didn't start, and systemd's log has the reason
    if (code != 0) {
      System.exit(code);
    }
  }

  static int run(String[] args) {
    // Java's TLS reads these once, the first time it's used, so they're set before anything else. The list's clients never renegotiate
    // a connection, so one asking to is refused; and a TLS session isn't resumed from a ticket, so each connection starts afresh.
    System.setProperty("jdk.tls.rejectClientInitiatedRenegotiation", "true");
    System.setProperty("jdk.tls.server.enableSessionTicketExtension", "false");

    Log screen = Log.screenOnly();

    if (args.length != 0) {
      screen.line("use: java -jar avpx-server.jar (it takes nothing more: its settings are always " + SETTINGS + ")");
      return 2;
    }

    Settings settings;

    try {
      settings = Settings.read(SETTINGS);
    } catch (Settings.Refused e) {
      screen.line(e.getMessage());
      return 2;
    } catch (IOException e) {
      screen.line("settings: " + SETTINGS + " could not be read (" + e.getClass().getSimpleName() + ")");
      return 2;
    }

    Log log = new Log(settings.logFile().isEmpty() ? null : Path.of(settings.logFile()), Instant::now, Log.SCREEN);

    // Who may play here (Settings.java's "access"). A relay that approves players asks the access store (AccessStore.java): who asked to
    // play here, and what its owner decided. An open relay (added 2026-12-02) takes the key each player's game sends by itself, any key
    // its ban list doesn't name (OpenApprovals.java, BanList.java), with no request and no approval. A store
    // or a ban list that can't be read, or holds anything this server wouldn't take, stops the server here, with the reason: the relay
    // never starts on a set of players nobody can vouch for.
    AccessStore access = null;
    OpenApprovals open = settings.open() ? new OpenApprovals(new Alias(settings.aliasKey())) : null;
    BanList bans = null;

    if (!settings.accessFolder().isEmpty() || !settings.banList().isEmpty()) {
      // Watched (Fourth's re-check of the access store, N3): opening reads requests.json, and the first turn below reads the decisions
      // files, before the store's own watch exists (AccessStore.start); opening the ban list reads it, before its own watch exists
      // (BanList.start). A file swapped for a named pipe at just that moment would make either wait for ever, and systemd never times
      // out a server that has started. So if they haven't finished in 60 s, the server stops here, for systemd to start it again: then a
      // pipe is refused before it's opened, as anything but a plain file is.
      Thread startWatch = Thread.ofPlatform().daemon().name("access-start-watch").start(() -> {
        try {
          Thread.sleep(AccessStore.STUCK_MILLISECONDS);
        } catch (InterruptedException e) {
          // The start finished in time
          return;
        }

        log.line("access: opening the store or the ban list, or the store's first turn, hasn't finished in 60 s; the server stops, for "
            + "systemd to start it again");
        Runtime.getRuntime().halt(1);
      });

      try {
        if (!settings.accessFolder().isEmpty()) {
          access = AccessStore.open(Path.of(settings.accessFolder()));

          // One turn before anything listens: a decision its owner left in the folder while the server was down, a revoke among them, is
          // taken before the relay hears its first A1, not a second after
          String problem = access.turn(System.currentTimeMillis());

          if (problem != null) {
            log.line("access store: " + problem + ", so the server did not start");
            log.close();
            return 1;
          }
        }

        // Read before anything listens, for the same reason: a key banned while the server was down is refused from its first A1
        if (!settings.banList().isEmpty()) {
          bans = BanList.open(Path.of(settings.banList()), open, log::line);
        }
      } catch (AccessStore.Refused | BanList.Refused e) {
        log.line(e.getMessage() + ", so the server did not start");
        log.close();
        return 1;
      } finally {
        startWatch.interrupt();
      }
    }

    // If the list stops on an error nobody expected (avpx/Fatal.java), or the access store stops (AccessStore.start: its folder is no
    // longer the server's own and 0700, or a turn of its owner's decisions has hung), or the ban list's looks stop (BanList.start: a read
    // has hung), or a relay's password checks stop (PasswordChecks.start: a check threw), the relay is told to stop too, and run() gives
    // 1, for systemd to start the server again. They all start before the relay's sockets, so the relay is handed over once it exists,
    // and checked for one that failed in between.
    AtomicBoolean partFailed = new AtomicBoolean();
    AtomicReference<RelaySockets> relayToStop = new AtomicReference<>();
    Runnable whenPartFails = () -> {
      partFailed.set(true);
      RelaySockets toStop = relayToStop.get();

      if (toStop != null) {
        toStop.stopSoon();
      }
    };

    // The relay speaks one protocol: version 1 (PROTOCOL.md), or version 2 (CRYPTO.md: handshake A, then everything sealed, in front of
    // the same games). Version 2 asks, at each A1, the access store (which Settings.java makes it have when it approves players) or the
    // open relay's approvals.
    Relay core;

    if (settings.protocol() == 2) {
      core = sealedRelay(settings, settings.open() ? open : access, log::line, whenPartFails, System.currentTimeMillis());
    } else {
      core = new RelayCore(settings.controlPort(), settings.relayPorts(), settings.region(), settings.passKey(), RandomBytes.secure(),
          new RelayCore.Limits(), System.currentTimeMillis());
    }

    Settings.ListSettings listSettings = settings.list();
    String who = settings.protocol() != 2 ? "" : settings.open() ? ", open to any player's key the ban list doesn't name"
        : ", approved players only";
    // the start line's part that says what a relay with a password asks of every player (the phrase only; the password is never logged)
    String askingPart = settings.password() != null ? ", asking every player for the relay's password" : "";
    log.line("server: starting the " + settings.region() + " relay, version " + settings.protocol() + " of the relay's messages, "
        + settings.relayPorts().length + " relay ports"
        + who
        + askingPart
        + (listSettings != null ? ", and the list for " + listSettings.relays().size() + " relays" : ", and no list"));

    ListServer list = null;
    AccessStore store = access;
    BanList banned = bans;

    // Who answers the list's access requests: the store, or, on an open relay, the ban list at once (AccessAnswers.java)
    AccessAnswers answers = settings.open() ? AccessAnswers.open(open) : store;

    // The store's own thread: the owner's decisions about once a second, and its line of counts once a minute
    if (store != null) {
      store.start(log::line, System::currentTimeMillis, whenPartFails);
    }

    // The ban list's own thread: the file looked at about once a second, and read again when it has changed
    if (banned != null) {
      banned.start(log::line, whenPartFails);
    }

    if (listSettings != null) {
      try {
        // The relay this server runs is the one GET /v1/relay-keys with no query answers for (CRYPTO.md section 12.2), and it says when
        // the server is open, so a game sends it no access request (modified 2026-12-03 for the AvP port)
        Listings listings = new Listings(listSettings.relays(), settings.region(), settings.open(), RandomBytes.secure(),
            System.currentTimeMillis());
        list = ListServer.start(listSettings, listings, answers, log::line, System::currentTimeMillis, whenPartFails);
      } catch (ListServer.CertificateProblem e) {
        log.line("list: the certificate files could not be used (" + e.getMessage() + "), so the server did not start");
        stopTurns(store, banned);
        log.close();
        return 1;
      } catch (IOException e) {
        log.line("list: the HTTPS port could not be used (" + e.getClass().getSimpleName() + "), so the server did not start");
        stopTurns(store, banned);
        log.close();
        return 1;
      }
    }

    RelaySockets relay;

    try {
      relay = RelaySockets.start(settings.relayAddress(), core, log::line, System::currentTimeMillis);
    } catch (IOException e) {
      log.line(e.getMessage());

      if (list != null) {
        list.stop();
      }

      stopTurns(store, banned);
      log.close();
      return 1;
    }

    relayToStop.set(relay);

    if (partFailed.get()) {
      relay.stopSoon();
    }

    ListServer started = list;
    Runtime.getRuntime().addShutdownHook(new Thread(() -> {
      log.line("server: stopping");
      relay.stop();

      if (started != null) {
        started.stop();
      }

      stopTurns(store, banned);
      log.close();
    }, "stop"));

    // The relay runs until the stop above ends it, or until it, the list or the store stops on something wrong: then the server ends with
    // 1, and systemd starts it afresh (deploy/avpx-java.service), rather than going on from a state nobody can vouch for
    relay.join();

    if (relay.failed() || partFailed.get()) {
      log.line("server: stopping, with 1, for systemd to start it again (the line before this says why)");
      stopTurns(store, banned);
      return 1;
    }

    return 0;
  }

  // A version 2 relay (CRYPTO.md), as the server runs it from its settings. approvals: who may come in at each A1 (the access store, or
  // the open relay's ban list). log and whenFailed: where a password check that throws is written, and who is told (PasswordChecks.start).
  // now: the time, in milliseconds since 1970.
  //
  // When the settings hold a password (its salt, rounds and hash: Settings.password; never the password itself), the relay asks every
  // session for it before that session may host or join. The checks' own thread is started here and handed to the relay
  // (PasswordChecks, SealedRelay.usePassword). It is a daemon, waiting for guesses, so it ends with the server.
  static SealedRelay sealedRelay(Settings settings, Approvals approvals, Consumer<String> log, Runnable whenFailed, long now) {
    SealedRelay relay = new SealedRelay(settings.controlPort(), settings.relayPorts(), settings.region(), settings.passKey(),
        settings.staticKeys(), approvals, RandomBytes.secure(), new SecureRandom(), new RelayCore.Limits(), new SealedRelay.Limits(), now);
    Settings.Password password = settings.password();

    if (password != null) {
      PasswordChecks checks = new PasswordChecks(password.salt(), password.iterations(), password.hash());
      checks.start(log, whenFailed);
      relay.usePassword(checks);
    }

    return relay;
  }

  // The access store's turns and the ban list's looks end, where there's one
  private static void stopTurns(AccessStore store, BanList banned) {
    if (store != null) {
      store.stopTurns();
    }

    if (banned != null) {
      banned.stopTurns();
    }
  }
}
