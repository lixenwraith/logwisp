#!/usr/bin/env bash
# logwisp delivery test: a line is delivered, or it is sent again. Each case that
# lost lines alone, over TLS with SCRAM: a receiver without room, a burst past a
# full queue, a stop while the receiver is down, a refused token, files that are
# not there yet. Then a minute of it all: 200 numbered lines a second, their file
# rotated as it goes, both ends killed in turns, the receiver's disk full for ten
# seconds of it. Over http_chain, or with CHAIN=tcp over tcp_chain.
# Requires: bash 5+, coreutils, openssl, prlimit. Linux dev host only. One-shot:
# either mode runs the checks and exits.

set -u
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"

RUN=$E2E_DIR/run/delivery
PKI=$RUN/pki
AUTH=$RUN/auth
PORT_ROOM=15901
PORT_DROP=15902
PORT_WAIT=15903
PORT_STOP=15904
PORT_RELOAD=15905
PORT_TOKEN=15906
PORT_SOAK=15907
CHAIN=${CHAIN:-http} # the link's transport: http or tcp
BURST=2000           # lines at once, past what the queues of a pipeline hold
SOAK=12000 # lines, 200 a second
e2e_init "$@"

declare -A PID=()
up() { # NAME: lw on NAME.toml, its log appended to NAME.out
	"$BIN" -c "$CONF/$1.toml" >>"$LOG/$1.out" 2>&1 &
	PID[$1]=$!
	PIDS+=($!)
	[[ " ${DAEMONS[*]} " == *" $1 "* ]] || DAEMONS+=("$1")
}
down() { # NAME [SIGNAL]
	kill "-${2:-TERM}" "${PID[$1]}"
	wait "${PID[$1]}" 2>/dev/null
}

# receiver FILE NAME PORT [FILE_SINK_LINES]: a pipeline that writes what peers
# send it to NAME/out/out.log, as it came, and answers them once it has
receiver() {
	mkdir -p "$RUN/$2/out"
	cat >>"$CONF/$1.toml" <<X
[[pipelines]]
name = "$2"
[pipelines.flow.format]
type = "raw"
[[pipelines.plugin_sources]]
id = "in"
type = "${CHAIN}_chain"
[pipelines.plugin_sources.config]
host = "127.0.0.1"
port = $3
confirm = true
[pipelines.plugin_sources.config.tls]
enabled = true
cert_file = "$PKI/receiver.crt"
key_file = "$PKI/receiver.key"
[pipelines.plugin_sources.config.auth]
type = "scram"
credentials_file = "$AUTH/users.toml"
[[pipelines.plugin_sinks]]
id = "file"
type = "file"
[pipelines.plugin_sinks.config]
directory = "$RUN/$2/out"
name = "out"
${4:-}
X
}
# sender FILE NAME PORT [CHAIN_SINK_LINES [FILE_SOURCE_LINES]]: one that follows
# NAME/in/app.log, its place kept unless told otherwise, and sends its lines to PORT
sender() {
	local place="position_file = \"$RUN/$2/app.places\"" gather=
	[[ $CHAIN == http ]] && gather='flush_interval_ms = 200'
	mkdir -p "$RUN/$2/in"
	: >"$RUN/$2/in/app.log"
	cat >>"$CONF/$1.toml" <<X
[[pipelines]]
name = "$2"
[[pipelines.plugin_sources]]
id = "app"
type = "file"
[pipelines.plugin_sources.config]
directory = "$RUN/$2/in"
pattern = "app.log"
raw = true
${5:-$place}
[[pipelines.plugin_sinks]]
id = "fwd"
type = "${CHAIN}_chain"
[pipelines.plugin_sinks.config]
host = "127.0.0.1"
port = $3
$gather
${4:-backoff_max_ms = 1000}
[pipelines.plugin_sinks.config.tls]
enabled = true
ca_file = "$PKI/ca.crt"
[pipelines.plugin_sinks.config.auth]
type = "scram"
username = "edge-01"
password_file = "$AUTH/edge-01.pass"
X
}

PAD=$(printf 'x%.0s' {1..600})
lines() { # FIRST LAST LENGTH: numbered lines, each whole up to its full stop
	local n
	for ((n = $1; n <= $2; n++)); do printf 'line %06d %s.\n' "$n" "${PAD:0:$3}"; done
}
append() { lines "${@:2}" >>"$RUN/$1/in/app.log"; }                       # NAME FIRST LAST LENGTH
held() { local n; n=$(grep -c '^line ' "$RUN/$1/out/out.log" 2>/dev/null); echo "${n:-0}"; } # NAME
holds() { (($(held "$1") >= $2)); }                                       # NAME COUNT

# audit NAME COUNT: of the numbers 1 to COUNT, how many are missing, how many came
# more than once, how many are out of order once those seen already are passed
# over, and how many lines are cut
audit() {
	awk -v count="$2" '
		/^Log rotation detected/ { next }
		!/^line [0-9]+ x*\.$/ { cut++; next }
		{ n = $2 + 0 }
		n in seen { if (seen[n]++ == 1) twice++; next }
		{ seen[n] = 1; if (n != last + 1) disorder++; if (n > last) last = n }
		END {
			for (i = 1; i <= count; i++) if (!(i in seen)) missing++
			print missing + 0, twice + 0, disorder + 0, cut + 0
		}' "$RUN/$1/out/out.log"
}
whole() { # LABEL NAME COUNT: every line arrived, once and in order
	local missing twice disorder cut
	read -r missing twice disorder cut <<<"$(audit "$2" "$3")"
	if ((missing + twice + disorder + cut)); then
		fail "$1: $missing missing, $twice twice, $disorder out of order, $cut cut"
	else
		pass "$1"
	fi
}

section "Setup"
need openssl prlimit
ports_free $PORT_ROOM $PORT_DROP $PORT_WAIT $PORT_STOP $PORT_RELOAD $PORT_TOKEN $PORT_SOAK
rm -rf "$RUN"
mkdir -p "$CONF" "$LOG" "$PKI" "$AUTH"
pki_ca
pki_leaf receiver receiver.internal serverAuth "IP:127.0.0.1"
add_users "$AUTH/users.toml" edge-01
info "test PKI and user edge-01 in $(short "$RUN")/"

receiver room_recv room $PORT_ROOM "min_disk_free_mb = 99999999"
sender room_send room $PORT_ROOM
receiver burst_recv drop $PORT_DROP
receiver burst_recv wait $PORT_WAIT
sender drop_send drop $PORT_DROP $'backoff_max_ms = 1000\nbuffer_size = 16' 'from = "start"'
sender wait_send wait $PORT_WAIT $'backoff_max_ms = 1000\nbuffer_size = 16\non_full = "wait"\nwait_timeout_ms = 0' 'from = "start"'
receiver stop_recv stop $PORT_STOP
receiver stop_recv reload $PORT_RELOAD
sender stop_send stop $PORT_STOP
sender reload_send reload $PORT_RELOAD
receiver token_recv token $PORT_TOKEN
sender token_send token $PORT_TOKEN $'backoff_min_ms = 20000\nbackoff_max_ms = 20000'
receiver soak_recv soak $PORT_SOAK
sender soak_send soak $PORT_SOAK $'backoff_max_ms = 1000\non_full = "wait"\nwait_timeout_ms = 0'

section "Files not there yet"
sed "s|$PKI|$RUN/later|" "$CONF/room_recv.toml" >"$CONF/later.toml"
out=$("$BIN" --check -c "$CONF/later.toml" 2>&1)
rc=$?
n=$(grep -c "^file missing: .*tls\.\(cert\|key\)_file: $RUN/later/" <<<"$out")
check "lw --check names the $n files missing, apart from what is wrong, and fails (exit $rc)" $((n == 2 && rc == 1))
"$BIN" --check --allow-missing -c "$CONF/later.toml" >>"$LOG/check.out" 2>&1
check "--allow-missing passes without them (exit $?)" $(($? == 0))
sed -i 's|^type = "raw"|type = "rare"|' "$CONF/later.toml"
"$BIN" --check --allow-missing -c "$CONF/later.toml" >>"$LOG/check.out" 2>&1
check "and fails what is wrong all the same (exit $?)" $(($? == 1))

for name in room_recv token_recv room_send drop_send wait_send stop_send reload_send token_send; do up $name; done
wait_port $PORT_ROOM && wait_port $PORT_TOKEN || abort "a receiver does not listen" room_recv
for name in room stop reload token; do
	wait_until 10 test -s "$RUN/$name/app.places" || abort "the $name sender does not follow its file" "${name}_send"
done
daemons_up
append room 1 5 0
append drop 1 $BURST 600
append wait 1 $BURST 600
append stop 1 20 0
append reload 1 20 0
append token 1 1 0
wait_until 10 holds token 1 || abort "no line reached the receiver" token_send

# The token's receiver loads its configuration again and forgets the token it gave
kill -HUP "${PID[token_recv]}"
wait_until 10 logged token_recv 'hot reload completed' || abort "the receiver did not reload" token_recv
append token 2 2 0
start=${EPOCHREALTIME/[.,]/}
wait_until 25 holds token 2
took=$(((${EPOCHREALTIME/[.,]/} - start) / 1000))

# The other senders have nobody to send to: one stops, one reloads, and what is
# written meanwhile is theirs to send too
down stop_send
kill -HUP "${PID[reload_send]}"
append stop 21 25 0
append reload 21 25 0
wait_until 10 logged reload_send 'hot reload completed' || abort "the sender did not reload" reload_send
up stop_send
wait_until 10 logged room_send 'Chain batch delivery failed' 2 || abort "the receiver without room said yes" room_send
room=$(held room)
down room_recv
sed -i '/^min_disk_free_mb/d' "$CONF/room_recv.toml"
up room_recv
up burst_recv
up stop_recv

section "A receiver without room"
check "it says no while it cannot write: it has $room of 5 lines" $((room == 0))
wait_until 15 holds room 5
whole "and has them once there is room, each once and in order" room 5

section "A burst past a full queue, the receiver down"
wait_until 20 holds wait $BURST
whole "on_full = \"wait\": all $BURST lines arrive, each once and in order" wait $BURST
warned=$(count drop_send "Entries dropped at a sink's full queue")
sleep 1
down drop_send
got=$(held drop)
dropped=$(grep -o 'dropped_in_all [0-9]*' "$LOG/drop_send.out" | tail -1)
dropped=${dropped##* }
check "the default drops, and lw's log has the count: $got lines arrived, ${dropped:-0} dropped, of $BURST" \
	$((warned == 1 && got + ${dropped:-0} == BURST && got < BURST))

section "A stop, and a reload, while the receiver is down"
for name in stop reload; do
	wait_until 15 holds $name 25
	whole "after a $name all 25 lines arrive, each once and in order" $name 25
done

section "A receiver that forgot its sender"
check "after a new login the line goes at once: $took ms, backoff_min_ms = 20000" $((took < 5000 && $(held token) == 2))
if [[ $CHAIN == http ]]; then
	n=$(count token_send 'Chain login no longer valid')
	check "its token was refused first ($((n)) time)" $((n == 1))
else
	n=$(count token_send 'Chain link established')
	check "its link was closed, and dialed again ($((n)) links)" $((n == 2))
fi
for name in room_recv room_send wait_send burst_recv stop_send reload_send stop_recv token_send token_recv; do down $name; done

section "A minute of it all"
# soak_writer: the lines at their rate, the file open as a program holds it, and
# renamed along .1, .2, ... as it goes
soak_writer() {
	local file=$RUN/soak/in/app.log n=0 due to rotate=700 archives=0 i fd start=${EPOCHREALTIME/[.,]/}
	exec {fd}>>"$file"
	while ((n < SOAK)); do
		due=$(((${EPOCHREALTIME/[.,]/} - start) * SOAK / 60000000))
		to=$((due < SOAK ? due : SOAK))
		((to > n)) && lines $((n + 1)) $to $((to % 80)) >&"$fd" && n=$to
		if ((n >= rotate)); then
			for ((i = archives++; i > 0; i--)); do mv "$file.$i" "$file.$((i + 1))"; done
			mv "$file" "$file.1"
			exec {fd}>&-
			exec {fd}>>"$file"
			rotate=$((n + 100 + n * 7919 % 900))
		fi
		sleep 0.02
	done
}
again() { # NAME SECONDS: killed, and up again after as long
	down "$1" KILL
	sleep "$2"
	up "$1"
	kills=$((kills + 1))
}
at() { local left=$(($1 - SECONDS + began)); ((left <= 0)) || sleep "$left"; } # SECOND of the minute
kills=0
up soak_recv
up soak_send
wait_port $PORT_SOAK && wait_until 10 test -s "$RUN/soak/app.places" || abort "the pair is not up" soak_recv
began=$SECONDS
soak_writer &
PIDS+=($!)
writer=$!
for second in 4 12; do
	at $second
	again soak_send 0.3
	at $((second + 4))
	again soak_recv 1
done
at 20
# Twice: a batch written between the look and the limit is past the first, which
# then lets nothing more in, so the second is just over what is there
for _ in 1 2; do
	full=$(($(stat -c %s "$RUN/soak/out/out.log") + 100)) # in the middle of a line, most likely
	prlimit --pid "${PID[soak_recv]}" --fsize=$full: || abort "cannot limit the receiver's files" soak_recv
done
at 25
again soak_send 0.3
at 30
size=$(stat -c %s "$RUN/soak/out/out.log")
refused=$(count soak_send 'status 503')
prlimit --pid "${PID[soak_recv]}" --fsize=unlimited:
for second in 34 42 50; do
	at $second
	again soak_recv 1
	at $((second + 4))
	again soak_send 0.3
done
at 57
again soak_send 0 && again soak_recv 0
wait "$writer"
wait_until 30 grep -q "^line $(printf %06d $SOAK) " "$RUN/soak/out/out.log"
read -r missing twice disorder cut <<<"$(audit soak $SOAK)"
archives=$(ls "$RUN/soak/in" | grep -c 'app.log\.')
info "$SOAK lines in $archives rotations, $kills kills"
check "the full disk took no line for ten seconds ($size bytes, $full the most), and the sender was told so $((refused)) times" $((size <= full && refused >= 2))
check "every number arrives: $missing missing" $((missing == 0))
check "in order, passing over the numbers seen already: $disorder out of it, $cut lines cut" $((disorder == 0 && cut == 0))
info "$twice of $SOAK came more than once: what was in flight at the kills"

summary
