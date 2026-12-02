#!/bin/sh
# Runs go-tcg-storage's command-line tools against tper-emu and checks what
# they report: the gate of the current step in docs/roadmap.md.
#
# The tools are built from the go-tcg-storage version that go.mod selects,
# or from the checkout in go.work when a workspace is in use, each in the
# directory of that module, so that their dependencies stay out of this
# module's go.mod. Set GO to use another go command.
set -eu

GO=${GO:-go}
module=github.com/open-source-firmware/go-tcg-storage

work=$(mktemp -d)
emu=
cleanup() {
	if [ -n "$emu" ]; then
		kill "$emu" 2>/dev/null || true
		wait "$emu" 2>/dev/null || true
	fi
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

fail() {
	echo "gate: $*" >&2
	if [ -f "$work/tper-emu.log" ]; then
		echo "gate: log of tper-emu:" >&2
		cat "$work/tper-emu.log" >&2
	fi
	exit 1
}

# Build tper-emu and the tools.
"$GO" build -o "$work/" ./cmd/tper-emu
dir=$("$GO" list -m -f '{{.Dir}}' "$module")
if [ -z "$dir" ]; then
	"$GO" mod download "$module"
	dir=$("$GO" list -m -f '{{.Dir}}' "$module")
fi
(cd "$dir" && "$GO" build -o "$work/" ./cmd/tcgdiskstat ./cmd/tcgsdiag)

# Start tper-emu and wait for its socket.
sock="$work/tper.sock"
"$work/tper-emu" --socket "$sock" 2>"$work/tper-emu.log" &
emu=$!
tries=0
until [ -S "$sock" ]; do
	tries=$((tries + 1))
	if [ "$tries" -gt 100 ] || ! kill -0 "$emu" 2>/dev/null; then
		fail "tper-emu did not create $sock"
	fi
	sleep 0.1
done

# tcgdiskstat shows the drive behind the socket as a Pyrite SSC 2 drive
# whose locking is supported but not enabled.
echo ">> tcgdiskstat $sock"
"$work/tcgdiskstat" "$sock" | tee "$work/tcgdiskstat.out"
grep -Eq 'TPer emulator +Socket +Pyrite 2 +l *$' "$work/tcgdiskstat.out" ||
	fail "tcgdiskstat does not show a Pyrite SSC 2 drive with locking supported"

# tcgsdiag lists the security protocols every SSC requires and shows the
# Level 0 Discovery of the default profile. Its later checks need the
# steps after 2.0 and fail until then; it reports them and exits with 0.
echo ">> tcgsdiag $sock"
"$work/tcgsdiag" "$sock" >"$work/tcgsdiag.out" 2>&1 ||
	fail "tcgsdiag failed: $(cat "$work/tcgsdiag.out")"
cat "$work/tcgsdiag.out"
for want in \
	'SecurityProtocols: [0 1 2]' \
	'PyriteV2: (*feature.PyriteV2)' \
	'BaseComID: (uint16) 4096' \
	'NumComID: (uint16) 1' \
	'LockingSupported: (bool) true' \
	'SupportedMechanisms: (feature.DataRemovalMechanism) 1'; do
	grep -Fq "$want" "$work/tcgsdiag.out" || fail "tcgsdiag does not report \"$want\""
done

# tper-emu stops on SIGTERM with status 0 and removes its socket.
kill "$emu"
status=0
wait "$emu" || status=$?
emu=
[ "$status" -eq 0 ] || fail "tper-emu exited with status $status"
[ ! -e "$sock" ] || fail "tper-emu left $sock behind"

echo "gate: passed"
