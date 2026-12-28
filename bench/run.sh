#!/usr/bin/env bash
# Runs the measurements described in README.md.
#
#   ./run.sh regress-inline    Core Rule Set regression suite, the engine as Go middleware
#   ./run.sh regress-traefik   the same suite through Traefik and its ForwardAuth middleware
#   ./run.sh probes            25 hand-written requests through Traefik
#   ./run.sh cpu               CPU time per request, in process
#   ./run.sh diff              verdicts of yxorp and Coraza on mutated requests, for 75 seconds
#   ./run.sh all               all of the above
#
# Environment:
#   ENGINE           what the first three measure: coraza (default), yxorp, or yxorp-plugin (yxorp
#                    with its own service and Traefik plugin, which also inspects responses;
#                    not for regress-inline). cpu always compares all
#   TRAEFIK_BIN      the Traefik binary (default: traefik on PATH)
#   RESULTS          where result files go (default: results)
#   BENCH_CPUS       processors the CPU benchmark may use, as taskset writes them (e.g. 0-3)
#   REGRESS_INCLUDE  only run regression tests whose id matches this expression (e.g. '^942')
#   CPUBENCH_FLAGS   extra flags for the CPU benchmark (e.g. '-rounds 1 -budget 300ms')
#
# A partial or shortened run overwrites the result files like a full one: point RESULTS
# somewhere else for those. Everything listens on 127.0.0.1 only. Logs and binaries go to .run/.

set -euo pipefail

TRAEFIK=$(command -v "${TRAEFIK_BIN:-traefik}" || true)
[[ -n $TRAEFIK && $TRAEFIK != /* ]] && TRAEFIK=$PWD/$TRAEFIK
cd "$(dirname "$0")"

RUN=.run
BIN=$RUN/bin
RESULTS=${RESULTS:-results}
# These addresses are also written in traefik/traefik.yml and traefik/dynamic.yml.
GUARDED=127.0.0.1:18090
UNGUARDED=127.0.0.1:18091
UPSTREAM=127.0.0.1:19001
DECIDE=127.0.0.1:19500
INLINE=127.0.0.1:18092

ENGINE=${ENGINE:-coraza}
DECIDER=(-engine "$ENGINE")
VIA="Traefik ForwardAuth"
case $ENGINE in
  coraza) NAME=Coraza ;;
  yxorp) NAME=yxorp ;;
  yxorp-plugin) NAME=yxorp; VIA="Traefik with its plugin"; DECIDER=(-engine yxorp -mode service) ;;
  *) echo "run.sh: unknown ENGINE $ENGINE" >&2; exit 2 ;;
esac

die() { echo "run.sh: $*" >&2; exit 1; }

only=()
[[ -n ${REGRESS_INCLUDE:-} ]] && only=(-include "$REGRESS_INCLUDE")

pids=()
stop_all() {
  local p
  for p in "${pids[@]:-}"; do
    [[ -n $p ]] && kill "$p" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  pids=()
}
trap stop_all EXIT

start() { # name, command...: run in the background, output in .run/<name>.out and .err
  local name=$1; shift
  "$@" >"$RUN/$name.out" 2>"$RUN/$name.err" &
  pids+=($!)
}

need_free() { # host:port...
  local a
  for a in "$@"; do
    if (exec 3<>"/dev/tcp/${a%:*}/${a##*:}") 2>/dev/null; then
      die "$a is already in use"
    fi
  done
}

wait_for_200() { # url, what it is
  local i
  for i in $(seq 1 150); do
    [[ $(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "$1" || true) == 200 ]] && return 0
    sleep 0.2
  done
  die "$2 did not come up, see $RUN/*.err"
}

build() {
  mkdir -p "$BIN" "$RESULTS"
  go build -o "$BIN/" ./cmd/...
  (cd .. && go build -o "bench/$BIN/yxorp" ./cmd/yxorp)
}

# Starts the backend, the decision service and Traefik. Arguments go to the decision service.
start_stack() {
  [[ -n $TRAEFIK ]] || die "Traefik not found: put it on PATH or set TRAEFIK_BIN (see README.md)"
  need_free "$GUARDED" "$UNGUARDED" "$UPSTREAM" "$DECIDE"
  start upstream "$BIN/upstream" -addr "$UPSTREAM"
  if [[ ${1:-} == product ]]; then # the real service, as a user runs it
    start decide "$BIN/yxorp" serve -listen "$DECIDE" -admin-listen ""
  else
    start decide "$BIN/decide" "${DECIDER[@]}" -addr "$DECIDE" "$@"
  fi
  local dir=traefik
  if [[ $ENGINE == yxorp-plugin ]]; then
    dir=$RUN/traefik-plugin
    local src=$dir/plugins-local/src/github.com/naveenchander30/yxorp
    rm -rf "$dir" && mkdir -p "$src/plugin"
    cp traefik-plugin/*.yml "$dir/" && cp ../.traefik.yml ../go.mod "$src/" && cp ../plugin/*.go "$src/plugin/"
    rm -f "$src"/plugin/*_test.go
  fi
  ( cd "$dir" && exec "$TRAEFIK" --configFile=traefik.yml ) >"$RUN/traefik.out" 2>"$RUN/traefik.err" &
  pids+=($!)
  wait_for_200 "http://$DECIDE/healthz" "the decision service"
  wait_for_200 "http://$GUARDED/" "Traefik"
}

regress_inline() {
  [[ $ENGINE != yxorp-plugin ]] || die "regress-inline has no Traefik: use ENGINE=yxorp"
  echo "== regression suite, $NAME as Go middleware"
  local overrides=third_party/coraza/ftw-overrides.yml
  [[ $ENGINE == yxorp ]] && overrides=ftw/yxorp-inline-overrides.yml
  need_free "$INLINE"
  start inline "$BIN/decide" "${DECIDER[@]}" -mode inline -addr "$INLINE" -profile crs-test -waf-log "$RUN/inline-waf.log"
  wait_for_200 "http://$INLINE/" "the inline WAF"
  "$BIN/regress" -target "$INLINE" -waf-log "$RUN/inline-waf.log" \
    -overrides "$overrides" \
    -label "$NAME as Go middleware" -out "$RESULTS/regress-$ENGINE-inline.json" ${only[@]+"${only[@]}"}
  stop_all
}

regress_traefik() {
  echo "== regression suite, $NAME behind $VIA"
  start_stack -profile crs-test -decisions none -waf-log "$RUN/traefik-waf.log"
  "$BIN/regress" -target "$GUARDED" -waf-log "$RUN/traefik-waf.log" \
    -overrides ftw/traefik-overrides.yml \
    -label "$NAME behind $VIA" -out "$RESULTS/regress-$ENGINE-traefik.json" ${only[@]+"${only[@]}"}
  stop_all
}

probes() {
  echo "== probes, $NAME behind $VIA (blocking, paranoia level 1)"
  if [[ $ENGINE == yxorp-plugin ]]; then start_stack product; else start_stack -profile default -decisions blocked; fi
  ./probes.sh "$GUARDED" "$RUN/decide.out" | tee "$RESULTS/probes-$ENGINE-traefik.txt"
  stop_all
}

cpu() {
  echo "== CPU time per request, in process"
  local pin=()
  [[ -n ${BENCH_CPUS:-} ]] && pin=(taskset -c "$BENCH_CPUS")
  # shellcheck disable=SC2086  # CPUBENCH_FLAGS is a list of flags
  ${pin[@]+"${pin[@]}"} "$BIN/cpubench" -engines coraza,coraza-re2,yxorp ${CPUBENCH_FLAGS:-} -out "$RESULTS/cpu.json"
}

compare() {
  echo "== yxorp and Coraza on the same mutated requests"
  # Coraza writes uploads to TMPDIR: if that is full, it rejects them and the run is worthless.
  "$BIN/diff" -duration "${DIFF_DURATION:-75s}" 2>"$RUN/diff.err" | tee "$RESULTS/diff.txt"
}

case ${1:-} in
  diff)            build; compare ;;
  regress-inline)  build; regress_inline ;;
  regress-traefik) build; regress_traefik ;;
  probes)          build; probes ;;
  cpu)             build; cpu ;;
  all)             build; regress_inline; regress_traefik; probes; cpu; compare ;;
  *) sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
