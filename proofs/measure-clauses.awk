# MEASURING ONLY (written 2026-11-11 for AVPx Dedicated Server, branch proofs-measure-7; brought to proofs-measure-9 on 2026-12-03 as it
# was; never merged, never the real Proofs). ProVerif's output with
# "set verboseRules = true" (every clause it makes), summarised so a run that makes millions of them leaves a log a person can read:
# - its RESULT lines, secrecy assumptions and errors go on to the output, as run.sh reads them;
# - every 2,000 lines, one line into the file "stats": how many lines so far, their bytes, and the average and longest of the last 2,000,
#   so a term that keeps growing shows as a size that keeps growing;
# - every 1,000th line, and the last 200, into the file "keep", each cut to a length a log can hold: which clauses those are.
# Round 10 (branch proofs-measure-10, 2026-12-03): every 100th line is also scanned for how many of its bytes are names' arguments (inside
# [ and ], brackets included), and each stats line says that share of the scanned bytes; and ProVerif's count lines and the OCaml
# runtime's heap lines are passed on, for the samples.
# Plain POSIX awk (Ubuntu's mawk is enough). Called by run.sh's measured_run as: awk -v keep=FILE -v stats=FILE -f measure-clauses.awk
function argbytes(s,    i, n, c, depth, inside) {
	n = length(s); depth = 0; inside = 0
	for (i = 1; i <= n; i++) {
		c = substr(s, i, 1)
		if (c == "[") { depth++; inside++ }
		else if (c == "]") { if (depth > 0) depth--; inside++ }
		else if (depth > 0) inside++
	}
	return inside
}
BEGIN { every = 1000; ring = 200; width = 1500 }
/^RESULT|secrecy assumption|[Ee]rror|out of memory|^Fatal|rules inserted|[Hh]eap/ { print; fflush() }
{
	n++
	len = length($0)
	bytes += len
	windowBytes += len
	if (len > windowMax) windowMax = len
	if (n % 100 == 0 && len > 0) { scanned += len; inArgs += argbytes($0) }
	if (n % every == 0) print "every " n ": " substr($0, 1, width) > keep
	last[n % ring] = substr($0, 1, width)
	if (n % 2000 == 0) {
		printf "stats: lines=%d bytes=%d average_last_2000=%d longest_last_2000=%d name_args_share_last_2000=%d%%\n", n, bytes, windowBytes / 2000, windowMax, (scanned ? 100 * inArgs / scanned : 0) > stats
		fflush(stats)
		windowBytes = 0
		windowMax = 0
		scanned = 0
		inArgs = 0
	}
}
END {
	first = n - ring + 1
	if (first < 1) first = 1
	for (i = first; i <= n; i++) print "last " i ": " last[i % ring] > keep
	printf "stats: lines=%d bytes=%d (the end)\n", n, bytes > stats
}
