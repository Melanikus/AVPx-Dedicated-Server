#!/bin/sh
# The tests of deploy/open-relay.sh, with no machine, no network and no root. Written 2026-12-03 by Melanikus for AVPx Dedicated Server.
#
#   sh deploy/test-open-relay.sh     exits 0 if every case holds, 1 if any doesn't
#
# Each case gets a folder of its own that stands in for the machine's / (AVPX_DEPLOY_ROOT), with settings shaped as a deployed relay's
# are: one that runs the list too, and one relay-only; a copy of open-relay.sh with deploy/banned.txt beside it; and stand-ins, first on
# PATH or beside the copy, for what would need root or reach out:
#   systemctl         says whether the deploy timer and the server are running, as the case asks, and notes each restart;
#   chown             notes what it was asked;
#   remote-deploy.sh  (beside the copy) notes its two values, and succeeds or fails as the case asks;
#   java              (the stand-in JDK's) the health check passes or fails, as the case asks.
# jq and openssl are the real ones: the "Deploy scripts" check runs this on Ubuntu, where both are the system's own.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
C1=1111111111111111111111111111111111111111
S1=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
PASS_KEY=5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a
SECRET_SEED=3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c
failed=0

fake="$work/fake"
mkdir -p "$fake"
cat > "$fake/systemctl" <<'STANDIN'
#!/bin/sh
# systemctl's stand-in: is-active answers as the case asks (the timer, and the server); restart is noted
echo "systemctl $*" >> "$FAKE_LOG"
case "$*" in
  "is-active --quiet avpx-pull.timer") [ "$FAKE_TIMER" = running ] ;;
  "is-active --quiet avpx-java") true ;;
  "restart avpx-java") true ;;
  *) true ;;
esac
STANDIN
cat > "$fake/chown" <<'STANDIN'
#!/bin/sh
echo "chown $*" >> "$FAKE_LOG"
STANDIN
chmod +x "$fake/systemctl" "$fake/chown"

check() {
  if [ "$1" = ok ]; then echo "ok    $2"; else echo "FAIL  $2"; failed=1; fi
}

# The settings of a relay that approves players, as a deployed one's: with the list, or relay-only
settings_with_list() {
  cat <<EOF
{
  "region": "newyork",
  "passKey": "$PASS_KEY",
  "protocol": 2,
  "accessFolder": "/var/lib/avpx",
  "staticKeys": { "p384Private": "$PASS_KEY$PASS_KEY", "p384Public": "04$PASS_KEY", "mlkemSeed": "$SECRET_SEED" },
  "list": { "address": "0.0.0.0", "port": 443, "certFile": "/etc/avpx/tls/fullchain.pem", "keyFile": "/etc/avpx/tls/privkey.pem",
    "relays": [{ "region": "newyork", "host": "ny.example.net", "port": 27500 }] }
}
EOF
}

settings_relay_only() {
  cat <<EOF
{ "region": "frankfurt", "passKey": "$PASS_KEY", "protocol": 2, "accessFolder": "/var/lib/avpx",
  "staticKeys": { "p384Private": "$PASS_KEY$PASS_KEY", "p384Public": "04$PASS_KEY", "mlkemSeed": "$SECRET_SEED" } }
EOF
}

# A case's machine: its settings, its state folder, its stand-in JDK, and a copy of the script with banned.txt and the stand-in
# remote-deploy.sh beside it. $1: the case's name; $2: the settings' text
machine() {
  case_dir="$work/$1"
  root="$case_dir/root"
  mkdir -p "$root/etc/avpx" "$root/var/lib/avpx" "$root/opt/avpx/current" "$root/opt/avpx-jdk/bin" "$case_dir/deploy"
  chmod 0750 "$root/etc/avpx"
  chmod 0700 "$root/var/lib/avpx"
  printf '%s\n' "$2" > "$root/etc/avpx/settings.json"
  chmod 0640 "$root/etc/avpx/settings.json"
  printf 'requests' > "$root/var/lib/avpx/requests.json"
  cat > "$root/opt/avpx-jdk/bin/java" <<'STANDIN'
#!/bin/sh
echo "health $*" >> "$FAKE_LOG"
[ "$FAKE_HEALTH" = ok ]
STANDIN
  chmod +x "$root/opt/avpx-jdk/bin/java"
  cp "$here/open-relay.sh" "$here/banned.txt" "$case_dir/deploy/"
  cat > "$case_dir/deploy/remote-deploy.sh" <<'STANDIN'
#!/bin/sh
echo "remote-deploy.sh $*" >> "$FAKE_LOG"
[ "$FAKE_DEPLOY" = ok ]
STANDIN
  : > "$case_dir/log"
}

# Runs the script in the case's machine. FAKE_TIMER, FAKE_DEPLOY and FAKE_HEALTH are the case's; the rest are its arguments
run() {
  status=0
  AVPX_DEPLOY_ROOT="$root" FAKE_LOG="$case_dir/log" PATH="$fake:$PATH" sh "$case_dir/deploy/open-relay.sh" "$@" > "$case_dir/out" 2>&1 ||
    status=$?
}

same_file() { cmp -s "$1" "$2"; }
leftovers() { ls -d "$root"/var/lib/avpx-open.* 2> /dev/null | wc -l | tr -d ' '; }

# 1 and 2. A relay with the list, and a relay-only one: opened, and remote-deploy.sh run
for shape in with_list relay_only; do
  machine "open-$shape" "$("settings_$shape")"
  cp "$root/etc/avpx/settings.json" "$case_dir/before.json"
  FAKE_TIMER=stopped FAKE_DEPLOY=ok FAKE_HEALTH=ok run "$C1" "$S1"
  new="$root/etc/avpx/settings.json"
  [ "$status" -eq 0 ] && check ok "$shape: exits 0" || check fail "$shape: exits 0 (it gave $status: $(cat "$case_dir/out"))"
  jq -e '(.access == "open") and (.aliasKey | test("^[0-9a-f]{64}$")) and (.banList == "/var/lib/avpx/banned.txt") and (has("accessFolder") | not)' \
    "$new" > /dev/null && check ok "$shape: open, an alias secret of 64 hex digits, the ban list, no access folder" ||
    check fail "$shape: the new settings' four fields"
  [ "$(jq -S 'del(.access, .aliasKey, .banList)' "$new")" = "$(jq -S 'del(.accessFolder)' "$case_dir/before.json")" ] &&
    check ok "$shape: everything else as it was (pass key, static keys, list)" || check fail "$shape: everything else as it was"
  secret=$(jq -r .aliasKey "$new")
  if grep -q "$secret" "$case_dir/out" "$case_dir/log"; then check fail "$shape: the alias secret was printed"; else check ok "$shape: the alias secret is printed nowhere"; fi
  copy=$(ls "$root"/etc/avpx/settings.json.before-open.* 2> /dev/null | head -n 1)
  [ -n "$copy" ] && same_file "$copy" "$case_dir/before.json" && check ok "$shape: a copy of the settings as they were is kept" ||
    check fail "$shape: a copy of the old settings"
  same_file "$root/var/lib/avpx/banned.txt" "$here/banned.txt" && check ok "$shape: the ban list made from deploy/banned.txt" ||
    check fail "$shape: the ban list"
  grep -q "^chown avpx:avpx $root/var/lib/avpx-open\.[A-Za-z0-9]*/banned.txt$" "$case_dir/log" && ! grep -q "^chown.*$root/var/lib/avpx/" "$case_dir/log" &&
    check ok "$shape: the ban list given to the server's user in root's own folder, never in the server's" ||
    check fail "$shape: the ban list's owner"
  grep -qx "remote-deploy.sh $C1 $S1" "$case_dir/log" && check ok "$shape: remote-deploy.sh run with the commit and the jars' sha256" ||
    check fail "$shape: remote-deploy.sh's values"
  [ "$(leftovers)" = 0 ] && check ok "$shape: its work folder is gone" || check fail "$shape: a work folder was left"
  [ "$(cat "$root/var/lib/avpx/requests.json")" = requests ] && check ok "$shape: the access folder's own files are left alone" ||
    check fail "$shape: requests.json changed"
done

# 3. remote-deploy.sh fails, and the server still runs healthy on the old settings: they go back, and it isn't restarted
machine deploy-fails-healthy "$(settings_with_list)"
cp "$root/etc/avpx/settings.json" "$case_dir/before.json"
FAKE_TIMER=stopped FAKE_DEPLOY=fail FAKE_HEALTH=ok run "$C1" "$S1"
[ "$status" -eq 1 ] && check ok "a failed deploy: exits 1" || check fail "a failed deploy: exits 1 (gave $status)"
same_file "$root/etc/avpx/settings.json" "$case_dir/before.json" && check ok "a failed deploy: the settings are back, byte for byte" ||
  check fail "a failed deploy: the settings back"
if grep -q '^systemctl restart' "$case_dir/log"; then check fail "a failed deploy, the server healthy: it was restarted"; else check ok "a failed deploy, the server healthy: left running"; fi
[ "$(leftovers)" = 0 ] && check ok "a failed deploy: its work folder is gone" || check fail "a failed deploy: a work folder was left"

# 4. remote-deploy.sh fails, and the server isn't healthy: the settings go back, it's restarted, and it says so
machine deploy-fails-unhealthy "$(settings_relay_only)"
cp "$root/etc/avpx/settings.json" "$case_dir/before.json"
FAKE_TIMER=stopped FAKE_DEPLOY=fail FAKE_HEALTH=fail run "$C1" "$S1"
[ "$status" -eq 1 ] && same_file "$root/etc/avpx/settings.json" "$case_dir/before.json" && check ok "a failed deploy, unhealthy: settings back, exits 1" ||
  check fail "a failed deploy, unhealthy: settings back, exits 1"
grep -q '^systemctl restart avpx-java$' "$case_dir/log" && check ok "a failed deploy, unhealthy: the server is restarted" ||
  check fail "a failed deploy, unhealthy: the restart"
grep -q "ISN'T HEALTHY" "$case_dir/out" && check ok "a failed deploy, unhealthy: it says so" || check fail "a failed deploy, unhealthy: the words"

# 5 to 8. Refused, with nothing changed: settings already open, protocol 1, explicitly approved, the deploy timer running
refused_case() {
  name=$1
  machine "refused-$2" "$3"
  cp "$root/etc/avpx/settings.json" "$case_dir/before.json"
  FAKE_TIMER=$4 FAKE_DEPLOY=ok FAKE_HEALTH=ok run "$C1" "$S1"
  if [ "$status" -eq 1 ] && same_file "$root/etc/avpx/settings.json" "$case_dir/before.json" && ! grep -q '^remote-deploy.sh' "$case_dir/log" \
    && [ ! -e "$root/var/lib/avpx/banned.txt" ] && [ -z "$(ls "$root"/etc/avpx/settings.json.before-open.* 2> /dev/null)" ]; then
    check ok "$name: refused, and nothing changed ($(tail -n 1 "$case_dir/out"))"
  else
    check fail "$name: refused, and nothing changed"
  fi
}
refused_case "settings already open" open '{ "protocol": 2, "access": "open", "aliasKey": "00", "banList": "/var/lib/avpx/banned.txt" }' stopped
refused_case "a version 1 relay" v1 '{ "region": "virginia", "passKey": "00", "accessFolder": "/var/lib/avpx" }' stopped
refused_case "a relay named approved on purpose" approved '{ "protocol": 2, "access": "approved", "accessFolder": "/var/lib/avpx" }' stopped
refused_case "the deploy timer running" timer "$(settings_relay_only)" running

# 9. A ban list already there is left as it is
machine banlist-there "$(settings_relay_only)"
printf '%s  # kept\n' "$PASS_KEY$PASS_KEY$PASS_KEY" > "$root/var/lib/avpx/banned.txt"
cp "$root/var/lib/avpx/banned.txt" "$case_dir/bans-before"
FAKE_TIMER=stopped FAKE_DEPLOY=ok FAKE_HEALTH=ok run "$C1" "$S1"
[ "$status" -eq 0 ] && same_file "$root/var/lib/avpx/banned.txt" "$case_dir/bans-before" && check ok "a ban list already there is left as it is" ||
  check fail "a ban list already there"

# 10. A dry run changes nothing, runs no deploy, and prints no secret (not the pass key, not a static key, not the alias secret)
machine dry "$(settings_with_list)"
cp "$root/etc/avpx/settings.json" "$case_dir/before.json"
FAKE_TIMER=stopped FAKE_DEPLOY=ok FAKE_HEALTH=ok run --dry-run "$C1" "$S1"
if [ "$status" -eq 0 ] && same_file "$root/etc/avpx/settings.json" "$case_dir/before.json" && ! grep -q '^remote-deploy.sh' "$case_dir/log" \
  && [ ! -e "$root/var/lib/avpx/banned.txt" ] && [ -z "$(ls "$root"/etc/avpx/settings.json.before-open.* 2> /dev/null)" ] && [ "$(leftovers)" = 0 ]; then
  check ok "a dry run: exits 0, and changes nothing"
else
  check fail "a dry run changes nothing ($(cat "$case_dir/out"))"
fi
if grep -q "$PASS_KEY\|$SECRET_SEED" "$case_dir/out"; then check fail "a dry run printed a secret"; else check ok "a dry run prints no secret"; fi
grep -q 'kept as it is: list, passKey, protocol, region, staticKeys' "$case_dir/out" && check ok "a dry run names what stays, by name only" ||
  check fail "a dry run's names ($(cat "$case_dir/out"))"

# 11. Its values, as remote-deploy.sh holds them
machine values "$(settings_relay_only)"
FAKE_TIMER=stopped FAKE_DEPLOY=ok FAKE_HEALTH=ok run "$C1" "${S1}0"
[ "$status" -eq 1 ] && ! grep -q '^remote-deploy.sh' "$case_dir/log" && check ok "a sha256 of 65 digits: refused" || check fail "a sha256 of 65 digits"
FAKE_TIMER=stopped FAKE_DEPLOY=ok FAKE_HEALTH=ok run "1111111111111111111111111111111111111x11" "$S1"
[ "$status" -eq 1 ] && check ok "a commit with a letter that isn't hex: refused" || check fail "a commit that isn't hex"

# 13. A link planted in the server's own folder (by a server someone had taken over) reaches nothing outside it: at banned.txt.new,
# the ban list is still made and nothing is written through the link; at banned.txt, it's left as it is and nothing is written through
# it. Symbolic links need a machine that makes them: on Linux (the "Deploy scripts" check) these rows must run; elsewhere they're noted
can_link=no
mkdir -p "$work/linktest"
echo x > "$work/linktest/target"
if ln -s "$work/linktest/target" "$work/linktest/link" 2> /dev/null && [ -L "$work/linktest/link" ]; then can_link=yes; fi
if [ "$can_link" = no ] && [ "$(uname -s)" = Linux ]; then check fail "symbolic links can't be made on this Linux, so the planted-link rows can't run"; fi
if [ "$can_link" = yes ]; then
  for at in banned.txt.new banned.txt; do
    machine "planted-$at" "$(settings_relay_only)"
    printf 'root-owned, untouched\n' > "$case_dir/outside"
    cp "$case_dir/outside" "$case_dir/outside-before"
    ln -s "$case_dir/outside" "$root/var/lib/avpx/$at"
    ln -s "$case_dir/outside-new" "$root/var/lib/avpx/$at.dangling"
    FAKE_TIMER=stopped FAKE_DEPLOY=ok FAKE_HEALTH=ok run "$C1" "$S1"
    if same_file "$case_dir/outside" "$case_dir/outside-before" && [ ! -e "$case_dir/outside-new" ] \
      && ! grep -q "^chown.*$case_dir/outside" "$case_dir/log"; then
      check ok "a link planted at $at: nothing outside the server's folder is written or given away"
    else
      check fail "a link planted at $at reached outside"
    fi
  done
else
  echo "note  the planted-link rows didn't run: this machine makes no symbolic links (they run on Linux, in the Deploy scripts check)"
fi

# 14. The settings' folder writable by others than root: refused, with nothing changed. It needs a file system that keeps Unix modes:
# on Linux (the "Deploy scripts" check) this row must run; elsewhere it's noted
machine etc-open "$(settings_relay_only)"
chmod 0770 "$root/etc/avpx"
if [ "$(stat -c %a "$root/etc/avpx")" = 770 ]; then
  cp "$root/etc/avpx/settings.json" "$case_dir/before.json"
  FAKE_TIMER=stopped FAKE_DEPLOY=ok FAKE_HEALTH=ok run "$C1" "$S1"
  if [ "$status" -eq 1 ] && same_file "$root/etc/avpx/settings.json" "$case_dir/before.json" && ! grep -q '^remote-deploy.sh' "$case_dir/log"; then
    check ok "/etc/avpx writable by its group: refused, and nothing changed ($(tail -n 1 "$case_dir/out"))"
  else
    check fail "/etc/avpx writable by its group ($(cat "$case_dir/out"))"
  fi
elif [ "$(uname -s)" = Linux ]; then
  check fail "this Linux keeps no Unix modes, so the settings-folder row can't run"
else
  echo "note  the settings-folder row didn't run: this file system keeps no Unix modes (it runs on Linux, in the Deploy scripts check)"
fi

# 15. A signal while remote-deploy.sh runs, before any switch (the stand-in sends it to the script, as Ctrl+C would): the settings go
# back as they were, it says so, and it ends with 130
machine signal "$(settings_with_list)"
cp "$root/etc/avpx/settings.json" "$case_dir/before.json"
cat > "$case_dir/deploy/remote-deploy.sh" <<'STANDIN'
#!/bin/sh
echo "remote-deploy.sh $*" >> "$FAKE_LOG"
kill -INT "$PPID"
exit 1
STANDIN
FAKE_TIMER=stopped FAKE_DEPLOY=ok FAKE_HEALTH=ok run "$C1" "$S1"
if [ "$status" -eq 130 ] && same_file "$root/etc/avpx/settings.json" "$case_dir/before.json" && grep -q 'stopped by a signal' "$case_dir/out" \
  && [ "$(leftovers)" = 0 ]; then
  check ok "a signal mid-build: the settings are back, it says so, its work folder is gone, and it ends with 130"
else
  check fail "a signal mid-build (status $status: $(cat "$case_dir/out"))"
fi

# 12. It never names a command that would change how the machine is reached
if grep -E '^[^#]*\b(ufw|sshd|iptables|nft|ssh-keygen|authorized_keys)\b' "$here/open-relay.sh" > /dev/null; then
  check fail "open-relay.sh names a firewall or SSH command"
else
  check ok "open-relay.sh names no firewall or SSH command, outside its comments"
fi

if [ "$failed" -ne 0 ]; then echo 'test-open-relay: some cases failed'; exit 1; fi
echo 'test-open-relay: every case holds'
