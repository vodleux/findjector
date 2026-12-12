#!/bin/sh
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
out="${BENCH_OUT:-$root/bench/results}"
threads="${BENCH_THREADS:-10}"
mkdir -p "$out"

cargo build --release -p findjector -p hostile-target --manifest-path "$root/Cargo.toml"
bin="$root/target/release"
"$bin/bench-target" wordlist > "$out/wordlist.txt"
"$bin/bench-target" truth > "$out/truth.txt"
"$bin/bench-target" &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT INT TERM
sleep 1

stats() { curl -s "http://127.0.0.1:$1/__stats"; }

run() {
  tool="$1"; port="$2"; label="$3"; shift 3
  stats "$port" > /dev/null
  start=$(date +%s.%N)
  "$@" > "$out/$tool-$label.log" 2>&1 || true
  end=$(date +%s.%N)
  requests=$(stats "$port")
  echo "$tool $label $start $end $requests" >> "$out/timings.txt"
}

: > "$out/timings.txt"
for pair in 18181:plain 18182:soft; do
  port="${pair%%:*}"; label="${pair#*:}"
  url="http://127.0.0.1:$port/"
  cache="$out/cache"
  FINDJECTOR_CACHE_DIR="$cache" run findjector "$port" "$label" \
    "$bin/findjector" -q scan "$url" --no-subdomains --no-exposure --offline --allow-private \
    --wordlist "$out/wordlist.txt" --rate 1000 --concurrency "$threads" --max-depth 0 \
    --max-requests 20000 --json "$out/findjector-$label.json"
  if command -v ffuf > /dev/null; then
    run ffuf "$port" "$label" ffuf -u "${url}FUZZ" -w "$out/wordlist.txt" -ac -t "$threads" \
      -o "$out/ffuf-$label.json" -of json -s
  fi
  if command -v feroxbuster > /dev/null; then
    run feroxbuster "$port" "$label" feroxbuster -u "$url" -w "$out/wordlist.txt" -t "$threads" \
      --depth 2 --no-state --silent --json -o "$out/feroxbuster-$label.json"
  fi
  if command -v katana > /dev/null; then
    run katana "$port" "$label" katana -u "$url" -d 3 -silent -jsonl -o "$out/katana-$label.jsonl"
  fi
done

python3 "$root/bench/score.py" "$out"
