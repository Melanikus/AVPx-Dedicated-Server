#!/bin/sh
# Opens a version 2 relay that approves players: its settings, and the build that runs them, in one go, or the machine as it was.
# Written 2026-12-03 by Melanikus for AVPx Dedicated Server.
#
#   sh open-relay.sh <commit> <jars sha256>              as root, from a copy of this repository's deploy/ folder
#   sh open-relay.sh --dry-run <commit> <jars sha256>    says what it would do, and changes nothing
#
# WHY: since 2026-12-02 a version 2 relay is open by default (any player's key its ban list doesn't name), and a build of that day or
# later REFUSES settings written for approval before it (an "accessFolder" and no "access"): they need an alias secret and a ban list,
# and the access folder taken out. An older build refuses the new settings just as firmly ("aliasKey" is a name it doesn't know). So the
# settings and the build change together, and go back together.
#
# WHAT IT DOES, in order, stopping at the first thing that isn't right:
#   1. checks its two values as remote-deploy.sh does; that it runs as root; that jq, openssl, systemctl and remote-deploy.sh (beside this
#      script) are there; that the machine's own deploy timer isn't running (avpx-pull.timer: stop it first, as deploy/README.md says
#      for any deploy by hand); and that /etc/avpx/settings.json is a plain file of the shape it changes: "protocol": 2, an "accessFolder",
#      and no "access", "aliasKey" or "banList";
#   2. keeps a copy of the settings, /etc/avpx/settings.json.before-open.<UTC time>, with their owner and mode;
#   3. the ban list: if /var/lib/avpx/banned.txt isn't there, deploy/banned.txt (beside this script) is put there, the server user's own,
#      0600, as deploy/README.md section 6 says. One already there is left as it is;
#   4. the alias secret: 32 bytes from openssl's own random, MADE ON THIS MACHINE, into a file only root can read, in a folder only root
#      can read, and from there only into the new settings. It's never printed, and never in a command's arguments, where another user
#      could see it; the file is shredded at the end, whatever happens;
#   5. the new settings, made by jq from the old: the "accessFolder" taken out; "access": "open", "aliasKey" and
#      "banList": "/var/lib/avpx/banned.txt" put in; everything else as it was. Written beside the old, with its owner and mode, read back
#      by jq (each of those fields must be as it should), and only then moved over the old, in one step;
#   6. remote-deploy.sh <commit> <jars sha256>: it fetches exactly that commit, builds it with no network, checks the jars by their
#      hash, switches, restarts the server and checks its health (Smoke --installed, which since 2026-12-03 knows an open relay), and on
#      a failure puts the release before back;
#   7. if remote-deploy.sh fails, the settings copy goes back over the new settings, and the server is restarted on whichever release is
#      in place, and its health checked the same way. Then it fails, saying what state the machine is in.
#
# WHAT IT NEVER TOUCHES: SSH, the firewall (ufw), the list's certificate, the access folder's own files (they stay, unused), and
# anything else of the machine's. Nothing here narrows a way in.
#
# ONE WINDOW, said plainly: between step 5 and remote-deploy.sh's restart (its build: a few minutes), the server keeps running on the
# settings it read when it started. If it stopped and restarted in that window, it would refuse the new settings until the switch, and
# systemd would keep trying every 5 s.
#
# AVPX_DEPLOY_ROOT: only deploy/test-open-relay.sh sets it, to a folder that stands in for /, so every step can be tested with no
# machine. On a real machine it's never set.
set -eu
LC_ALL=C
export LC_ALL
umask 077

root=${AVPX_DEPLOY_ROOT:-}
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
settings="$root/etc/avpx/settings.json"
state="$root/var/lib/avpx"
banlist_path=/var/lib/avpx/banned.txt
banlist="$root$banlist_path"
current="$root/opt/avpx/current"
jdk="$root/opt/avpx-jdk"
service=avpx-java
timer=avpx-pull.timer
server_user=avpx

say() { echo "open-relay: $*"; }
refuse() { say "$*"; exit 1; }

dry=no
if [ "${1:-}" = --dry-run ]; then
  dry=yes
  shift
fi

# 1. The two values, as remote-deploy.sh checks them (it checks them again itself)
[ "$#" -eq 2 ] || refuse "give exactly the commit and the jars' sha256 (and --dry-run first, to change nothing)"
commit=$1
want=$2
case "$commit" in *[!0-9a-f]*) refuse 'the commit must be 40 hex digits, small letters' ;; esac
case "$want" in *[!0-9a-f]*) refuse "the jars' sha256 must be 64 hex digits, small letters" ;; esac
[ "${#commit}" -eq 40 ] || refuse 'the commit must be 40 hex digits, small letters'
[ "${#want}" -eq 64 ] || refuse "the jars' sha256 must be 64 hex digits, small letters"

[ -n "$root" ] || [ "$(id -u)" -eq 0 ] || refuse 'run it as root'

for tool in jq openssl systemctl; do
  command -v "$tool" > /dev/null || refuse "$tool isn't on this machine"
done

[ "$dry" = yes ] || [ -f "$here/remote-deploy.sh" ] || refuse "remote-deploy.sh isn't beside this script ($here)"
[ -f "$here/banned.txt" ] || refuse "banned.txt isn't beside this script ($here)"

if systemctl is-active --quiet "$timer"; then
  refuse "$timer is running: stop it first (systemctl stop $timer), so no deploy of its own starts in the middle of this one"
fi

# The settings: a plain file, reached with no link, of exactly the shape this changes
[ -f "$settings" ] && [ ! -L "$settings" ] || refuse "$settings isn't a plain file"
shape=$(jq -r 'if (.protocol == 2) and has("accessFolder") and (has("access") | not) and (has("aliasKey") | not)
  and (has("banList") | not) then "approving" elif .access == "open" then "open" else "other" end' "$settings") ||
  refuse "jq couldn't read $settings as JSON"
case "$shape" in
  approving) ;;
  open) refuse "$settings is open already: nothing to change here (a later build goes in with remote-deploy.sh alone)" ;;
  *) refuse "$settings isn't a version 2 relay's that approves players (\"protocol\": 2, an \"accessFolder\", no \"access\"), so it's left as it is" ;;
esac
[ -d "$state" ] && [ ! -L "$state" ] || refuse "$state isn't a folder (the server's StateDirectory: deploy/avpx-java.service)"

# A folder only root can read, for the alias secret and the new settings while they're made; gone at the end, whatever happens
work=$(mktemp -d "$root/var/lib/avpx-open.XXXXXXXXXX")
chmod 0700 "$work"
alias_file="$work/alias"
end() {
  if [ -f "$alias_file" ]; then
    if command -v shred > /dev/null; then shred -u "$alias_file" 2> /dev/null || rm -f "$alias_file"; else rm -f "$alias_file"; fi
  fi
  rm -rf "$work"
}
trap end EXIT

# 4. The alias secret, made here (step 4 comes first: the new settings need it), into a file only root can read
openssl rand -hex 32 | tr -d '\r\n' > "$alias_file"
grep -qx '[0-9a-f]\{64\}' "$alias_file" || refuse "openssl didn't give 64 hex digits"

# 5. The new settings, made from the old, in the work folder: nothing of the machine's has changed yet
jq --rawfile alias "$alias_file" --arg ban "$banlist_path" \
  'del(.accessFolder) | .access = "open" | .aliasKey = $alias | .banList = $ban' "$settings" > "$work/settings.json" ||
  refuse "jq couldn't make the new settings"
jq -e --arg ban "$banlist_path" '(.protocol == 2) and (.access == "open") and (.aliasKey | test("^[0-9a-f]{64}$"))
  and (.banList == $ban) and (has("accessFolder") | not)' "$work/settings.json" > /dev/null ||
  refuse "the new settings didn't read back as they must"

if [ "$dry" = yes ]; then
  say "DRY RUN: nothing has changed. With the real run:"
  say "  a copy of $settings would be kept beside it, as settings.json.before-open.<UTC time>"
  if [ -e "$banlist" ]; then say "  $banlist is there already, and would be left as it is"; else say "  $banlist would be made from $here/banned.txt, $server_user's own, 0600"; fi
  # Only the names of what stays, never its values: the settings hold the relay's pass key and its static private keys
  say "  in $settings: \"access\": \"open\", \"banList\": \"$banlist_path\", an \"aliasKey\" made on this machine, and no \"accessFolder\"; the rest"
  say "  kept as it is: $(jq -r 'keys - ["access", "aliasKey", "banList"] | join(", ")' "$work/settings.json")"
  say "  then remote-deploy.sh $commit $want; if it failed, the copy back, and the server restarted unless it is healthy"
  exit 0
fi

# 2. The copy of the settings, with their owner and mode
when=$(date -u +%Y%m%dT%H%M%SZ)
copy="$settings.before-open.$when"
cp -p "$settings" "$copy"
say "the settings as they were are kept in $copy"

# 3. The ban list, if there's none
if [ -e "$banlist" ]; then
  say "$banlist is there already: left as it is"
else
  cp "$here/banned.txt" "$banlist.new"
  chown "$server_user:$server_user" "$banlist.new"
  chmod 0600 "$banlist.new"
  mv -f "$banlist.new" "$banlist"
  say "$banlist made from deploy/banned.txt, $server_user's own, 0600"
fi

# 5, in place: the new settings beside the old, with their owner and mode, then over them in one step
cp "$work/settings.json" "$settings.new"
chown --reference="$settings" "$settings.new"
chmod --reference="$settings" "$settings.new"
mv -f "$settings.new" "$settings"
say "the new settings are in place: open, with an alias secret made here, the ban list, and no access folder"

healthy() {
  systemctl is-active --quiet "$service" || return 1
  "$jdk/bin/java" -jar "$current/avpx-smoke.jar" --installed > /dev/null || return 1
}

# 6. The build, by its hash, and its health
if sh "$here/remote-deploy.sh" "$commit" "$want"; then
  say "$commit is in place, open, and healthy. The copy of the old settings stays in $copy"
  exit 0
fi

# 7. Back: the settings as they were. A server still running on them (remote-deploy.sh stopped before its switch: the fetch, the build or
# the hash) is left running; otherwise it is restarted on whichever release is in place.
say "remote-deploy.sh failed: putting the settings back as they were"
cp -p "$copy" "$settings"
if ! healthy; then
  systemctl restart "$service" || true
fi
if healthy; then
  say "the settings are back, and the release in place is healthy on them. Nothing is open"
else
  say "THE SETTINGS ARE BACK, BUT THE RELEASE IN PLACE ISN'T HEALTHY ON THEM: look at journalctl -u $service"
fi
exit 1
