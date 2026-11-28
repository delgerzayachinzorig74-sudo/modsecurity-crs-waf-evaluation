#!/usr/bin/env bash

cd "$HOME/waf-thesis-research" || exit 1

EXP="05-experiments/nikto/NIK-02_DetectionOnly"

date -Iseconds > "$EXP/configuration/start-time.txt"
date +%s%N > "$EXP/configuration/start-time-ns.txt"

nikto \
    -host http://192.168.1.14:80 \
    -vhost dvwa.test \
    -Plugins 'headers;httpoptions;report_json' \
    -ipv4 \
    -nointeractive \
    -ask no \
    -nocheck \
    -nolookup \
    -timeout 10 \
    -Format json \
    -output "$EXP/tool-output/NIK-02-nikto" \
    2>&1 | tee "$EXP/tool-output/NIK-02-terminal.txt"

EXIT_CODES=("${PIPESTATUS[@]}")

date +%s%N > "$EXP/configuration/end-time-ns.txt"
date -Iseconds > "$EXP/configuration/end-time.txt"

echo "${EXIT_CODES[0]}" > "$EXP/configuration/nikto-exit-code.txt"
echo "${EXIT_CODES[1]}" > "$EXP/configuration/tee-exit-code.txt"

echo "Nikto exit code: ${EXIT_CODES[0]}"
echo "Tee exit code: ${EXIT_CODES[1]}"
