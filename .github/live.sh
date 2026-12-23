#!/usr/bin/env bash
# Runs a cvecat command for live.yml, and adds its output to the job's summary.
# usage: live.sh TITLE EXPECTED COMMAND...
#
# EXPECTED is a word that the list of what was read has to contain, or "". The
# findings themselves are not checked. If cve.cat cannot be reached, that is a
# notice and no failure: there is nothing wrong with cvecat then.
set -u
title=$1 expected=$2
shift 2

output=$("$@" 2>&1) && code=0 || code=$?
printf '%s\n' "$output"
{
  printf '<details><summary>%s (exit code %s)</summary>\n\n```text\n' "$title" "$code"
  printf '%s\n' "$output" | head -c 60000 # a summary holds 1 MB in all
  printf '\n```\n\n</details>\n\n'
} >> "${GITHUB_STEP_SUMMARY:-/dev/null}"

if [ "$code" = 3 ]; then
  echo "::notice title=$title::cve.cat could not be reached, so nothing was checked"
  exit 0
fi
if [ "$code" != 0 ]; then
  echo "::error title=$title::exit code $code"
  exit 1
fi
# What was read comes after the findings, one line for each, with a number.
if ! printf '%s\n' "$output" | grep -E '[1-9][0-9]* (packages?|findings?)' | grep -qF -- "$expected"; then
  echo "::error title=$title::nothing says that packages or findings of \"$expected\" were read"
  exit 1
fi
