#!/bin/sh
# Runs ProVerif on every model in proofs/, and on the variants that break one half of the hybrid or both, and checks each query gives
# the answer it must. Written 2026-11-09 by Melanikus for AVPx Dedicated Server.
# Modified 2026-11-10 by Melanikus: one group at a time, so the Proofs check can run them side by side (proofs.yml); each ProVerif run
# held to a time limit; pqik's query 1 with names that take no arguments (below). Later the same day: secrecy assumptions in every pqik and
# pqxx run, each checked by ProVerif itself (secrets, below). Round 6, the same night: one variant to a group, so each runs on a machine
# of its own; a memory cap; an authentication query alone without phase 1; pqnk's secrecy assumptions; and ProVerif's own line for each
# assumption, shown and required.
# Modified 2026-12-02 by Melanikus: the open relay's two models (CRYPTO.md section 14): pqik-open.pv, handshake A on a relay that
# takes any key its ban list doesn't name, with the password as a weak secret (its group pqik-open-w), and alias.pv, the per-server
# alias, an equivalence; and their positive controls that aren't a broken half ("unbanned", "linked", below).
#
#   sh proofs/run.sh [group]   needs proverif and timeout on the PATH (GitHub's "Proofs" check installs ProVerif); exits 0 only if every
#                              answer is the one written below. A group is one variant of one query: pqnk-as-written, pqik-q2-dh-broken,
#                              pqxx-q4-both-broken and so on (--groups lists them). pqnk, pqik-q1 to pqik-q3, pqxx-q1 to pqxx-q4,
#                              pqik-open-q1 to pqik-open-q5, pqik-open-w or alias do every variant of that query; with none, every group,
#                              one after another.
#
# EVERY QUERY STAYS. A query that isn't proved yet keeps its answer here and fails, so the check stays red until every one is proved
# (Tao 1: a blind spot fails the gate). Splitting the queries changes nothing in the analysis: ProVerif builds its clauses afresh for
# each query declaration (its manual, section 6.7.2, "Grouping queries"), so a model with one query does what that query's own part of
# the whole model does.
#
# PHASE 1, which gives the static keys away after the sessions, stays in every run that asks a secrecy query (forward secrecy), and is
# taken out of a run that asks one authentication query alone. That loses nothing: ProVerif's manual (2.05, section 4.1.6, "Phases")
# says that at the change to phase 1 "all processes which have not yet reached phase i >= 1 are discarded", and in our models only that
# one line is in phase 1, so every event an authentication query asks about happens in phase 0, before the keys are given away. A trace
# that breaks such a query breaks it before phase 1, and is a trace of the model without that line too. The same section: "if a
# protocol discloses a session key after the conclusion of a session, then the secrecy of the data exchanged during that session may be
# compromised but not its authenticity." With it out, the static keys can be assumed secret throughout (secrets, below). Measured: pqxx's
# query 3 ended in a minute this way (proofs-measure 06bd42b, round 4), and was still running at 13 minutes with phase 1 (round 5).
#
# THE TIME LIMIT. Each ProVerif run gets PROOFS_RUN_MINUTES minutes (60 unless set, from 1 to 340). A run that hasn't ended by then fails,
# as one that stops does. A limit can only cost a proof, never make one.
#
# THE MEMORY LIMIT. Each ProVerif run gets PROOFS_MEMORY_GIB gibibytes of address space (14 unless set, from 1 to 2048), so a run that
# needs more stops with "out of memory" and fails, saying so, instead of starving the machine until GitHub loses it (round 5: four
# runners shut down or lost, with no word from ProVerif). GitHub's standard runner for a public repository has 16 GB. A limit can only
# cost a proof, never make one.
#
# THE VARIANTS of each model, made here from it, never kept:
#   as written     every query true
#   dh-broken      the attacker is given the ECDH static keys from the start, and       every query true: ML-KEM alone holds them
#                  every ECDH secret an honest side computes
#   kem-broken     the same for ML-KEM                                                  every query true: ECDH alone holds them
#   both-broken    the attacker is given both                                           every query false: so the model isn't
#                                                                                       trivially true, and the hybrid is what protects
#                                                                                       (pqik-open's ban queries, 4 and 5, are the
#                                                                                       relay's own check, true in every variant; its
#                                                                                       weak secret, an equivalence, "cannot be proved",
#                                                                                       as ProVerif never says an equivalence is false)
# And two more, each the positive control of a query no broken half touches (added 2026-12-02):
#   unbanned       pqik-open with its ban lines (BAN) taken out                         queries 4 and 5 false: the banned keys are taken
#   linked         alias.pv with server 1's alias secret given away (LINKED)            "cannot be proved": its alias is then matched
# alias.pv has no ECDH or ML-KEM, so it has no broken halves: as written and linked only.
# A broken half is broken entirely, in every model (pqnk and pqxx since 2026-11-10, as pqik was): with its static keys the attacker can
# play that side, so with both broken every authentication query fails too, and is held to it.
# A variant is made by switching on the lines marked LEAKDH or LEAKKEM. ProVerif writes one "RESULT ... is true." or "... is false." line
# a query, in the order the queries are written; "cannot be proved" fails wherever an answer is required.
set -euf

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
group=${1:-all}
minutes=${PROOFS_RUN_MINUTES:-60}
gib=${PROOFS_MEMORY_GIB:-14}

# EVERY QUERY IS IN A GROUP (2026-11-10). The queries are written once, here, and each has the four variants: proofs.yml's
# matrix must be exactly the groups this makes (its first job checks that, with --groups), and the models must be exactly these three
# with exactly these many queries. So a model or a query added later, or a group dropped from the matrix, can't sit unproved while the
# check stays green: each fails it until it's given its place here, its block below, and its place in the matrix. And a group that runs
# nothing fails (at the end), so a group named here with no block can't pass either.
queries='pqnk pqik-q1 pqik-q2 pqik-q3 pqxx-q1 pqxx-q2 pqxx-q3 pqxx-q4 pqik-open-q1 pqik-open-q2 pqik-open-q3 pqik-open-q4 pqik-open-q5 pqik-open-w'
kinds='as-written dh-broken kem-broken both-broken'
groups=''
for q in $queries; do
  for k in $kinds; do groups="$groups $q-$k"; done
done
# The positive controls that aren't a broken half, and alias.pv, which has none (THE VARIANTS, above)
groups="$groups pqik-open-q4-unbanned pqik-open-q5-unbanned alias-as-written alias-linked"
queries="$queries alias"
groups=${groups# }
if [ "$group" = --groups ]; then echo "$groups"; exit 0; fi
models=$(find "$here" -maxdepth 1 -name '*.pv' -exec basename {} \; | LC_ALL=C sort | tr '\n' ' ')
if [ "$models" != 'alias.pv pqik-open.pv pqik.pv pqnk.pv pqxx.pv ' ]; then echo "proofs: the models are $models, not alias.pv pqik-open.pv pqik.pv pqnk.pv pqxx.pv: each needs its groups"; exit 1; fi
for counted in pqnk:2 pqik:3 pqxx:4 pqik-open:5 alias:0; do
  n=$(grep -c '^query ' "$here/${counted%%:*}.pv" || true)
  if [ "$n" != "${counted#*:}" ]; then echo "proofs: ${counted%%:*}.pv has $n queries, not ${counted#*:}: each needs its group"; exit 1; fi
done
# pqik-open's weak secret is a line of its own, switched on only in its group (pqik-open-w), and alias.pv's equivalence is its one choice
if [ "$(grep -c '^(\*WEAK weaksecret pw\. WEAK\*)$' "$here/pqik-open.pv")" != 1 ]; then echo 'proofs: pqik-open.pv has no single weak secret line'; exit 1; fi
if [ "$(grep -c 'choice\[' "$here/alias.pv")" != 1 ]; then echo 'proofs: alias.pv has no single choice'; exit 1; fi

case "$minutes" in ''|*[!0-9]*) echo 'proofs: PROOFS_RUN_MINUTES is a whole number of minutes'; exit 2 ;; esac
if [ "$minutes" -lt 1 ] || [ "$minutes" -gt 340 ]; then echo 'proofs: PROOFS_RUN_MINUTES is from 1 to 340'; exit 2; fi
case "$gib" in ''|*[!0-9]*) echo 'proofs: PROOFS_MEMORY_GIB is a whole number of gibibytes'; exit 2 ;; esac
if [ "$gib" -lt 1 ] || [ "$gib" -gt 2048 ]; then echo 'proofs: PROOFS_MEMORY_GIB is from 1 to 2048'; exit 2; fi
# MEASURING ONLY (branch proofs-measure-9, 2026-12-03): the seconds between measured_run's samples, when set
if [ -n "${PROOFS_SAMPLE_SECONDS:-}" ]; then
  case "$PROOFS_SAMPLE_SECONDS" in *[!0-9]*) echo 'proofs: PROOFS_SAMPLE_SECONDS is a whole number of seconds'; exit 2 ;; esac
  if [ "$PROOFS_SAMPLE_SECONDS" -lt 1 ] || [ "$PROOFS_SAMPLE_SECONDS" -gt 3600 ]; then echo 'proofs: PROOFS_SAMPLE_SECONDS is from 1 to 3600'; exit 2; fi
  command -v pgrep > /dev/null || { echo 'proofs: pgrep is not on the PATH, so no run could be measured'; exit 1; }
fi
case "$group" in ''|*[!a-z0-9-]*) group=not-a-group ;; esac
case " all $queries $groups " in
  *" $group "*) ;;
  *) echo 'proofs: the group is one of --groups (a query and a variant, as pqxx-q3-dh-broken), a query (pqnk, pqik-q1 to pqik-q3, pqxx-q1 to pqxx-q4), or none for all of them'; exit 2 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failed=0
ran=0

command -v proverif > /dev/null || { echo 'proofs: proverif is not on the PATH'; exit 1; }
command -v timeout > /dev/null || { echo 'proofs: timeout is not on the PATH, so no run could be held to its time limit'; exit 1; }

# SECRECY ASSUMPTIONS (added 2026-11-10, from the Proofs' round 4 measures; pqnk's in round 6): "not attacker(...)" for every secret the
# variant doesn't give away. A broken half gives away its static keys and every result an honest side computes with that half (dhes, ss1
# and the rest), never the ephemeral exponents, ML-KEM keys and coins themselves. So:
#   as written:  every static key, and every ephemeral secret;
#   dh-broken:   the ML-KEM static keys, and every ephemeral secret;
#   kem-broken:  the ECDH static keys, and every ephemeral secret;
#   both-broken: every ephemeral secret.
# A static key is assumed secret only in phase 0 when the run keeps phase 1, which gives it away after the sessions, and throughout when
# it doesn't (PHASE 1, above). ProVerif then drops every clause that needs the attacker to know one of them, and it checks each assumption
# itself: one that can be derived stops the run with an error, which fails here. ProVerif's manual (2.05, section 6.7.2, page 116): "The
# use of secrecy assumptions preserves soundness because ProVerif also checks that F cannot be derived; if it can be derived, ProVerif
# fails with an error message." Each check also writes a line, "ok, secrecy assumption verified: fact unreachable attacker(...)", and a
# run passes only with that line for every assumption it was given (variant, below), so the log shows each one was checked.
# With them, pqik's query 2 ended in a minute (proofs-measure 06bd42b, round 4), where without them it ran out of memory or time.
secrets() {
  of=$1; kind=$2; later=$3
  case "$of" in
    pqnk) dhstatic='new sdh'; kemstatic='new skem'; ephemeral='new e|new ek|new r1|new re|new r2' ;;
    pqik|pqik-open) dhstatic='new sdh|cdhHonest'; kemstatic='new skem|ckemHonest'; ephemeral='new e|new ek|new r1|new re|new r2|new r3' ;;
    pqxx) dhstatic='new hdh|new jdh'; kemstatic='new hkem|new jkem'; ephemeral='new e|new ek|new r3|new he|new r2|new r4' ;;
    *) return 0 ;;
  esac
  case "$kind" in
    as-written) statics="$dhstatic|$kemstatic" ;;
    dh-broken) statics=$kemstatic ;;
    kem-broken) statics=$dhstatic ;;
    *) statics='' ;;
  esac
  old_ifs=$IFS
  IFS='|'
  for s in $statics; do printf 'not attacker(%s)%s.\n' "$s" "$later"; done
  for s in $ephemeral; do printf 'not attacker(%s).\n' "$s"; done
  IFS=$old_ifs
}

# MEASURING ONLY (branch proofs-measure-9, written 2026-12-03 for AVPx Dedicated Server; never merged, never the real Proofs). One
# ProVerif run, under exactly variant's limits (ulimit -v, timeout), in the background, measured every PROOFS_SAMPLE_SECONDS seconds,
# one "sample" line each time:
# - its memory, from /proc: VmPeak and VmSize, its address space, which is what the limit holds (ulimit -v counts what's reserved, not
#   what's in use), and VmRSS and VmHWM, what's in use now and the most that ever was. A VmSize far above VmRSS would mean the limit is
#   reached by address space reserved, not by memory used;
# - ProVerif's own last count line ("N rules inserted. Base: B rules ... Queue: Q rules."), so a base or a queue that keeps growing shows.
# With PROOFS_RULES=1 as well, ProVerif shows every clause it makes (set verboseRules = true; its manual: "display each clause created
# during the solving process"), which stops its count lines, so the clauses go through proofs/measure-clauses.awk instead: their number
# and sizes every 2,000 (the "stats" in each sample), every 1,000th clause and the last 200 kept, and its RESULT lines passed on. That
# shows which clause shapes grow. ProVerif's exit code goes in "$1.code", as variant reads it. (The round 7 branch looked the run up by
# its command line, which timeout's shares, so a sample could be timeout's; here it's the one process named proverif.)
# Round 10 (branch proofs-measure-10, 2026-12-03): the awk also passes on the OCaml runtime's heap lines (OCAMLRUNPARAM v=0x04), and
# ProVerif's count lines if it writes any (with PROOFS_RULES it doesn't: the stats' lines= is then the count, of the clauses shown), so
# every sample has its last heap line and the share of clause bytes inside names' arguments, and every heap line is shown at the end.
measured_run() {
  f=$1; lab=$2
  rm -f "$f.code" "$f.stats" "$f.kept"
  if [ -n "${PROOFS_RULES:-}" ]; then
    { echo 'set verboseRules = true.'; cat "$f"; } > "$f.verbose" && mv "$f.verbose" "$f"
    ( ( ulimit -v $((gib * 1048576)); timeout "${minutes}m" proverif "$f"; echo $? > "$f.code" ) 2>&1 \
      | awk -v keep="$f.kept" -v stats="$f.stats" -f "$here/measure-clauses.awk" > "$f.out" ) &
  else
    ( ( ulimit -v $((gib * 1048576)); timeout "${minutes}m" proverif "$f"; echo $? > "$f.code" ) > "$f.out" 2>&1 ) &
  fi
  bg=$!
  start=$(date +%s)
  while kill -0 "$bg" 2> /dev/null; do
    sleep "$PROOFS_SAMPLE_SECONDS"
    pid=$(pgrep -n -x proverif || true)
    mem=''
    if [ -n "$pid" ] && [ -r "/proc/$pid/status" ]; then
      mem=$(awk '/^Vm(Peak|Size|HWM|RSS):/ { sub(":", "", $1); printf "%s%s_kib=%s", sep, $1, $2; sep = " " }' "/proc/$pid/status" 2> /dev/null || true)
    fi
    count=$(grep -a 'rules inserted' "$f.out" 2> /dev/null | tail -n 1 || true)
    stat=$(tail -n 1 "$f.stats" 2> /dev/null || true)
    heap=$(grep -a -i 'heap' "$f.out" 2> /dev/null | tail -n 1 || true)
    echo "  sample $lab: $(( $(date +%s) - start ))s ${mem:-no_proverif} ${count} ${stat} ${heap}"
  done
  wait "$bg" 2> /dev/null || true
  [ -s "$f.code" ] || echo 1 > "$f.code"
  if [ -s "$f.kept" ]; then sed 's/^/  kept: /' "$f.kept" | head -c 2000000; fi
  grep -a -i 'heap' "$f.out" 2> /dev/null | sed 's/^/  heap: /' | tail -n 200 || true
}

# One run: the model, the variant's name, the sed edits that make it (or nothing), which query (0 for every one, w for pqik-open's weak
# secret alone), whether every name is made with no arguments ("names": see pqik below), and the answers its queries must give, one word
# each ("true", "false", or "unproved" for "cannot be proved")
variant() {
  model=$1; name=$2; edits=$3; only=$4; names=$5; want=$6
  # Its query's group (pqnk, or the model and query, as pqxx-q3, or pqik-open-w), and whether this run is to do it. only is compared as
  # text throughout, since it may be w.
  query=$model
  if [ "$only" = w ]; then query="$model-w"; elif [ "$only" != 0 ]; then query="$model-q$only"; fi
  if [ "$group" != all ] && [ "$group" != "$query" ] && [ "$group" != "$query-$name" ]; then return 0; fi
  label="$model $name"
  if [ "$only" = w ]; then label="$model weak secret $name"; elif [ "$only" != 0 ]; then label="$model q$only $name"; fi
  if [ "$names" = yes ]; then label="$label, names"; fi
  file="$work/$model-q$only-$name.pv"
  if [ -n "$edits" ]; then sed "$edits" "$here/$model.pv" > "$file.whole"; else cp "$here/$model.pv" "$file.whole"; fi
  # MEASURING ONLY (round 10): PROOFS_RELAY_NAMES=1 gives the relay's four fresh names only epub as argument (ProVerif's "new a[x]"),
  # in place of every field of A1 the relay took. Each of the four lines must change exactly once, or this run fails. Fewer arguments
  # can only lose precision ("cannot be proved", a fail), never soundness.
  if [ -n "${PROOFS_RELAY_NAMES:-}" ]; then
    sed 's/^  new re: exponent;$/  new re[epub]: exponent;/; s/^  new r2: coins;$/  new r2[epub]: coins;/; s/^  new r3: coins;$/  new r3[epub]: coins;/; s/^  new sid: bitstring;$/  new sid[epub]: bitstring;/' "$file.whole" > "$file.relay"
    for n in 're\[epub\]: exponent' 'r2\[epub\]: coins' 'r3\[epub\]: coins' 'sid\[epub\]: bitstring'; do
      if [ "$(grep -c "^  new $n;\$" "$file.relay")" -ne 1 ]; then echo "FAIL  $label: PROOFS_RELAY_NAMES found no single line for $n"; failed=1; return 0; fi
    done
    mv "$file.relay" "$file.whole"
    label="$label, relay names on epub"
  fi

  # names: every "new x: t" becomes "new x[]: t". At least 4 lines must change, or the model has moved on and this would prove nothing
  if [ "$names" = yes ]; then
    sed 's/^\( *\)new \([A-Za-z0-9_]*\): /\1new \2[]: /' "$file.whole" > "$file.named"
    n=$(diff "$file.whole" "$file.named" | grep -c '^>' || true)
    if [ "$n" -lt 4 ]; then echo "FAIL  $label: names changed $n lines, not 4 or more"; failed=1; return 0; fi
    mv "$file.named" "$file.whole"
  fi

  # One query: a query starts at a line beginning "query " and ends at the line ending with its "."; every other one becomes a comment.
  # Then exactly one must be left. For the weak secret alone (w), every query becomes a comment (ProVerif proves a weak secret as an
  # equivalence, which it can't in a file that has a query), and its own line, switched on by the edits, must be there.
  if [ "$only" = 0 ]; then
    mv "$file.whole" "$file"
  else
    if ! awk -v only="$only" '
      /^query / { n++; inside = 1 }
      { line = $0 }
      inside && (only == "w" || n != only + 0) { line = "(* " $0 " *)" }
      inside && /\.[ \t]*$/ { inside = 0 }
      { print line }
      END { if (only != "w" && n < only + 0) exit 3 }
    ' "$file.whole" > "$file"; then
      echo "FAIL  $label: $model has no query $only"; failed=1; return 0
    fi
    left=$(grep -c '^query ' "$file" || true)
    if [ "$only" = w ]; then
      if [ "$left" -ne 0 ]; then echo "FAIL  $label: $left queries left, not 0"; failed=1; return 0; fi
      if [ "$(grep -c '^weaksecret pw\.' "$file")" -ne 1 ]; then echo "FAIL  $label: its weak secret line isn't switched on"; failed=1; return 0; fi
    elif [ "$left" -ne 1 ]; then echo "FAIL  $label: $left queries left, not 1"; failed=1; return 0
    fi
  fi

  # Phase 1 (PHASE 1, above): kept with a secrecy query ("query attacker(...)") or with every query; taken out when one authentication
  # query is asked alone. The model must have that line exactly once, and start no phase anywhere else ("phase N;", the instruction,
  # which the comments' words never are), or this would change something it can't see.
  later=' phase 0'
  if [ "$only" != 0 ] && ! grep -q '^query attacker(' "$file"; then
    if [ "$(grep -c '^  | (phase 1; out(c, (' "$file")" -ne 1 ]; then echo "FAIL  $label: no single phase-1 line to take out"; failed=1; return 0; fi
    if [ "$(grep -c 'phase [0-9][0-9]*;' "$file")" -ne 1 ]; then echo "FAIL  $label: a phase is started in more places than the one line"; failed=1; return 0; fi
    sed '/^  | (phase 1; out(c, (/d' "$file" > "$file.nophase"
    mv "$file.nophase" "$file"
    later=''
    label="$label, no phase 1"
  fi

  # The secrecy assumptions this model and variant allow (secrets, above), just before the one "process" line. None for the weak secret:
  # it's an equivalence, and ProVerif's manual promises secrecy assumptions' checks for queries, so none is leaned on there.
  if [ "$only" = w ]; then : > "$file.secrets"; else secrets "$model" "$name" "$later" > "$file.secrets"; fi
  if [ -s "$file.secrets" ]; then
    if [ "$(grep -c '^process$' "$file")" -ne 1 ]; then echo "FAIL  $label: no single \"process\" line to put the secrecy assumptions before"; failed=1; return 0; fi
    awk -v extra="$file.secrets" '/^process$/ { while ((getline line < extra) > 0) print line } { print }' "$file" > "$file.assumed"
    mv "$file.assumed" "$file"
    label="$label, $(wc -l < "$file.secrets" | tr -d ' ') secrets"
  fi

  ran=$((ran + 1))
  # The memory limit (THE MEMORY LIMIT, above) is set in a subshell of its own, so it holds ProVerif and nothing else of this script.
  # MEASURING ONLY (branch proofs-measure-9, 2026-12-03; never merged, never the real Proofs): with PROOFS_SAMPLE_SECONDS set, the same
  # run, under the same limits, is measured (measured_run, above); without it, this line is exactly the real Proofs'.
  if [ -n "${PROOFS_SAMPLE_SECONDS:-}" ]; then
    measured_run "$file" "$label"
    code=$(cat "$file.code")
  elif ( ulimit -v $((gib * 1048576)); exec timeout "${minutes}m" proverif "$file" ) > "$file.out" 2>&1; then code=0; else code=$?; fi
  if [ "$code" -eq 124 ]; then
    echo "FAIL  $label: ProVerif didn't end in $minutes minutes"; tail -n 3 "$file.out"; failed=1; return 0
  fi
  if [ "$code" -ne 0 ] && grep -q 'out of memory' "$file.out"; then
    echo "FAIL  $label: ProVerif ran out of memory (its limit is $gib GiB)"; tail -n 3 "$file.out"; failed=1; return 0
  fi
  if [ "$code" -ne 0 ]; then
    echo "FAIL  $label: ProVerif stopped"; tail -n 20 "$file.out"; failed=1; return 0
  fi

  # Every secrecy assumption it was given has ProVerif's own line saying it was checked (SECRECY ASSUMPTIONS, above): the name, as
  # attacker(name[...]) or, for a later phase, attacker_p1(name[...])
  if [ -s "$file.secrets" ]; then
    while IFS= read -r assumed; do
      secret=$(printf '%s\n' "$assumed" | sed 's/^not attacker(\(new \)\{0,1\}\([A-Za-z0-9_]*\)).*/\2/')
      if ! grep -Eq "ok, secrecy assumption verified: fact unreachable attacker(_p[0-9]+)?\\($secret\\[" "$file.out"; then
        echo "FAIL  $label: no line from ProVerif saying the secrecy assumption on $secret was checked"; failed=1; return 0
      fi
    done < "$file.secrets"
    echo "  $label: $(wc -l < "$file.secrets" | tr -d ' ') secrecy assumptions, each one verified by ProVerif"
  fi
  grep '^RESULT' "$file.out" | sed "s/^/  $label: /"
  got=$(grep '^RESULT' "$file.out" | sed -n 's/.* is \(true\)\.$/\1/p; s/.* is \(false\)\.$/\1/p; s/.*cannot be proved.*/unproved/p' | tr '\n' ' ' | sed 's/ $//')
  # The answers, word by word against what they must be
  set -- $got
  ok=yes
  for must in $want; do
    answer=${1:-none}
    [ "$#" -gt 0 ] && shift
    if [ "$must" != "$answer" ]; then ok=no; fi
  done
  [ "$#" -eq 0 ] || ok=no
  if [ "$ok" = yes ]; then echo "ok    $label: $got"; else echo "FAIL  $label: got \"$got\", must be \"$want\""; failed=1; fi
}

dh='s/(\*LEAKDH //; s/ LEAKDH\*)//'
kem='s/(\*LEAKKEM //; s/ LEAKKEM\*)//'

# Each variant runs only if this run's group asks for it (variant, above): all, its query, or its query and variant.
#
# pqnk: 1 secrecy, 2 the relay's authentication. Handshake A as the code has it until pqIK lands (CRYPTO.md section 14)
variant pqnk as-written '' 0 no 'true true'
variant pqnk dh-broken "$dh" 0 no 'true true'
variant pqnk kem-broken "$kem" 0 no 'true true'
variant pqnk both-broken "$dh; $kem" 0 no 'false false'

# pqik: 1 secrecy, 2 the relay's authentication to the game, 3 the honest player's to the relay. Broken here means broken entirely:
# the attacker gets that half's static secrets as well as every result an honest side computes, so each half alone must hold all three,
# and with both broken every one fails.
#
# Query 1 runs with names that take no arguments ("names" above). As written, a fresh name is, to ProVerif, a function of every message
# its session took before it, and in pqik those nest session in session until the clauses don't fit in memory (the measures, round 2).
# Taking the arguments away only makes ProVerif's picture coarser, never wrong. ProVerif's own manual (2.05, October 17, 2023, section
# 6.7.2, "Performance and termination", page 120) says a name's arguments "tune the performance and precision of the analysis", and:
# "In any case, the internal representation of names always includes session identifiers (necessary for soundness) and variables needed
# to answer queries." So a "true" with names is a proof; at worst names turns a true into "cannot be proved", which fails here.
# With names, query 1 was proved in 2.5 minutes (round 3); queries 2 and 3 don't end with it either, so they run as written.
variant pqik as-written '' 1 yes 'true'
variant pqik dh-broken "$dh" 1 yes 'true'
variant pqik kem-broken "$kem" 1 yes 'true'
variant pqik both-broken "$dh; $kem" 1 yes 'false'
for q in 2 3; do
  variant pqik as-written '' "$q" no 'true'
  variant pqik dh-broken "$dh" "$q" no 'true'
  variant pqik kem-broken "$kem" "$q" no 'true'
  variant pqik both-broken "$dh; $kem" "$q" no 'false'
done

# pqxx: 1 and 2 secrecy (joiner's, host's), 3 the host's authentication, 4 the joiner's
for q in 1 2 3 4; do
  variant pqxx as-written '' "$q" no 'true'
  variant pqxx dh-broken "$dh" "$q" no 'true'
  variant pqxx kem-broken "$kem" "$q" no 'true'
  variant pqxx both-broken "$dh; $kem" "$q" no 'false'
done

# pqik-open (added 2026-12-02): handshake A on an open relay. 1 to 3 as pqik's (query 1 with names, as there), 4 and 5 the ban by key
# and by alias, each with its own positive control (unbanned), and the password as a weak secret (w)
unban='/(\*BAN\*)$/d'
weak='s/(\*WEAK //; s/ WEAK\*)//'
variant pqik-open as-written '' 1 yes 'true'
variant pqik-open dh-broken "$dh" 1 yes 'true'
variant pqik-open kem-broken "$kem" 1 yes 'true'
variant pqik-open both-broken "$dh; $kem" 1 yes 'false'
for q in 2 3; do
  variant pqik-open as-written '' "$q" no 'true'
  variant pqik-open dh-broken "$dh" "$q" no 'true'
  variant pqik-open kem-broken "$kem" "$q" no 'true'
  variant pqik-open both-broken "$dh; $kem" "$q" no 'false'
done
for q in 4 5; do
  variant pqik-open as-written '' "$q" no 'true'
  variant pqik-open dh-broken "$dh" "$q" no 'true'
  variant pqik-open kem-broken "$kem" "$q" no 'true'
  variant pqik-open both-broken "$dh; $kem" "$q" no 'true'
  variant pqik-open unbanned "$unban" "$q" no 'false'
done
variant pqik-open as-written "$weak" w no 'true'
variant pqik-open dh-broken "$weak; $dh" w no 'true'
variant pqik-open kem-broken "$weak; $kem" w no 'true'
variant pqik-open both-broken "$weak; $dh; $kem" w no 'unproved'

# alias (added 2026-12-02): the per-server alias, an equivalence, and its positive control
variant alias as-written '' 0 no 'true'
variant alias linked 's/(\*LINKED //; s/ LINKED\*)//' 0 no 'unproved'

if [ "$ran" -eq 0 ]; then echo 'proofs: nothing was run'; exit 1; fi
if [ "$failed" -ne 0 ]; then echo 'proofs: some answers are not the ones they must be'; exit 1; fi
echo 'proofs: every answer is the one it must be'
