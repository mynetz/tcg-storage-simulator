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

# log_lines prints the number of lines in the log of tper-emu.
log_lines() {
	wc -l <"$work/tper-emu.log"
}

# expect_log waits for a line matching an extended regular expression in
# the log of tper-emu, after a given line, and fails the gate if none
# appears. tper-emu logs a request after its reply, so the line of a
# tool's last request may arrive after the tool has exited.
expect_log() { # after-line pattern what
	tries=0
	until tail -n "+$(($1 + 1))" "$work/tper-emu.log" | grep -Eq "$2"; do
		tries=$((tries + 1))
		[ "$tries" -le 50 ] || fail "$3"
		sleep 0.1
	done
}

# tcgsdiag runs tcgsdiag, which reports its failures and exits with 0,
# prints its output and keeps it in $work/tcgsdiag.out.
tcgsdiag() {
	echo ">> tcgsdiag $sock"
	"$work/tcgsdiag" "$sock" >"$work/tcgsdiag.out" 2>&1 ||
		fail "tcgsdiag failed: $(cat "$work/tcgsdiag.out")"
	cat "$work/tcgsdiag.out"
}

# expect_output fails the gate unless a file holds each of the given
# fixed strings.
expect_output() { # file what string...
	file=$1 what=$2
	shift 2
	for want; do
		grep -Fq "$want" "$file" || fail "$what does not report \"$want\""
	done
}

# stack_reset matches the log line of a successful STACK_RESET of the base
# ComID of the default profile, 0x1000: the only answer on that ComID
# that carries 16 bytes, a response header and a status.
stack_reset='type=IF_RECV id=[0-9]+ status=SUCCESS protocol=0x02 comid=0x1000 alloc_length=[0-9]+ length=16 '

# properties_2048 and properties_1mib match the log line of the response
# to Properties on the base ComID with the HostProperties that
# go-tcg-storage offers for a buffer of 2048 bytes and of 1 MiB: the TPer
# properties of the default profile and the host's values, which the TPer
# takes as offered. They carry 404 and 412 bytes, which no other
# ComPacket on that ComID does.
properties_2048='type=IF_RECV id=[0-9]+ status=SUCCESS protocol=0x01 comid=0x1000 alloc_length=[0-9]+ length=404 '
properties_1mib='type=IF_RECV id=[0-9]+ status=SUCCESS protocol=0x01 comid=0x1000 alloc_length=[0-9]+ length=412 '

# Build tper-emu and the tools.
"$GO" build -o "$work/" ./cmd/tper-emu
dir=$("$GO" list -m -f '{{.Dir}}' "$module")
if [ -z "$dir" ]; then
	"$GO" mod download "$module"
	dir=$("$GO" list -m -f '{{.Dir}}' "$module")
fi
(cd "$dir" && "$GO" build -o "$work/" ./cmd/tcgdiskstat ./cmd/tcgsdiag ./cmd/sedlockctl ./cmd/gosedctl)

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
# Level 0 Discovery of the default profile. The drive has no dynamic
# ComIDs, so tcgsdiag cannot allocate one and uses the base ComID. On it,
# tcgsdiag resets the stack and opens a control session, which reports
# the TPer's MaxComPacketSize, and verifies it by opening and closing a
# session to the Admin SP. It opens sessions until the TPer reports that
# none are available, which happens at the second, and closes the first.
# In a session to the Admin SP, it reads the MSID, random bytes, TPerInfo
# and the life cycle of the Locking SP, and authenticates SID with the
# MSID. Its checks of the Locking SP need step 2e: it stops as the
# Locking SP is not activated.
before=$(log_lines)
tcgsdiag
expect_output "$work/tcgsdiag.out" tcgsdiag \
	'SecurityProtocols: [0 1 2]' \
	'PyriteV2: (*feature.PyriteV2)' \
	'BaseComID: (uint16) 4096' \
	'NumComID: (uint16) 1' \
	'LockingSupported: (bool) true' \
	'SupportedMechanisms: (feature.DataRemovalMechanism) 1' \
	'Unable to auto-allocate ComID: operation is not supported' \
	'Creating control session with ComID 0x00001000' \
	'TPer MaxComPacketSize: 2048' \
	'Established working control session (extended properties=true, MaxComPacketSize=1048576)' \
	'Opened 1 session(s)' \
	'Session #0 closed' \
	'MSID PIN:' \
	'|TCG-STORAGE-SIMU|' \
	'Generated random numbers: [' \
	'02 23 00 08 55 25 40 00  00 00 00 01' \
	'(string) (len=6) "Pyrite"' \
	'ProgrammaticResetEnable: (*bool)' \
	'Life cycle state on Locking SP: 8' \
	'Successfully authenticated as Admin SID' \
	'Admin SP testing done' \
	'Locking SP not activated'
for unwanted in 'Querying TPer MaxComPacketSize failed' 'NewControlSession failed' \
	'Verifying control session failed' 's.NewSession (#' 'Session.Close (#' \
	'Could not open Admin SP session' 'table.Admin_C_PIN_MSID_GetPIN failed' 'table.ThisSP_Random failed' \
	'table.Admin_TPerInfo failed' 'table.Admin_SP_GetLifeCycleState failed' \
	'table.ThisSP_Authenticate (SID) failed' 'Closing Admin SP session failed'; do
	! grep -Fq "$unwanted" "$work/tcgsdiag.out" || fail "tcgsdiag reports \"$unwanted\""
done
expect_log "$before" "$stack_reset" "tcgsdiag did not reset the stack of the base ComID"
expect_log "$before" "$properties_2048" "tcgsdiag did not receive the response to Properties for a buffer of 2048 bytes"
expect_log "$before" "$properties_1mib" "tcgsdiag did not receive the response to Properties for a buffer of 1 MiB"

# sedlockctl falls back to the base ComID as well, resets its stack,
# opens its control session and a session to the Admin SP, in which it
# reads the MSID and the life cycle of the Locking SP. It stops there, as
# it does not activate the Locking SP, which needs step 2e anyway.
echo ">> sedlockctl $sock list"
before=$(log_lines)
PASS=gate "$work/sedlockctl" "$sock" list >"$work/sedlockctl.out" 2>&1 || true
cat "$work/sedlockctl.out"
! grep -Fq 'failed to create control session' "$work/sedlockctl.out" ||
	fail "sedlockctl could not open its control session"
! grep -Fq 'admin session creation failed' "$work/sedlockctl.out" ||
	fail "sedlockctl could not open its session to the Admin SP"
expect_output "$work/sedlockctl.out" sedlockctl 'locking SP not active, but activation not requested'
expect_log "$before" "$stack_reset" "sedlockctl did not reset the stack of the base ComID"
expect_log "$before" "$properties_1mib" "sedlockctl did not receive the response to Properties"

# gosedctl initial-setup takes ownership of the drive: it reads the MSID,
# authenticates SID with it, and sets SID's PIN to the hash of the
# password. Activating the Locking SP needs step 2e, so the command fails
# there with NOT_AUTHORIZED. It leaves its session open, which the
# STACK_RESET of the next tool aborts.
echo ">> gosedctl initial-setup $sock"
if SID_PASS=gate "$work/gosedctl" initial-setup "$sock" >"$work/gosedctl.out" 2>&1; then
	cat "$work/gosedctl.out"
	fail "gosedctl initial-setup succeeded, but Activate needs step 2e"
fi
cat "$work/gosedctl.out"
expect_output "$work/gosedctl.out" "gosedctl initial-setup" 'Read MSID Pin' 'Set new password' \
	'LockingSPActivate() failed: method returned status NOT_AUTHORIZED'

# SID's PIN is no longer the MSID, so tcgsdiag cannot authenticate SID.
tcgsdiag
expect_output "$work/tcgsdiag.out" tcgsdiag 'table.ThisSP_Authenticate (SID) failed: authentication failed' \
	'SID is changed from MSID, will not continue'

# gosedctl reset-sid authenticates SID with the hash of the password and
# gives it the MSID as its PIN again, after which tcgsdiag authenticates
# SID with the MSID.
echo ">> gosedctl reset-sid $sock"
SID_PASS=gate "$work/gosedctl" reset-sid "$sock" >"$work/gosedctl.out" 2>&1 ||
	fail "gosedctl reset-sid failed: $(cat "$work/gosedctl.out")"
cat "$work/gosedctl.out"
tcgsdiag
expect_output "$work/tcgsdiag.out" tcgsdiag 'Successfully authenticated as Admin SID'

# tper-emu stops on SIGTERM with status 0 and removes its socket.
kill "$emu"
status=0
wait "$emu" || status=$?
emu=
[ "$status" -eq 0 ] || fail "tper-emu exited with status $status"
[ ! -e "$sock" ] || fail "tper-emu left $sock behind"

echo "gate: passed"
