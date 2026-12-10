#!/bin/bash
# SPDX-License-Identifier: MIT
# Copyright (c) 1993-1994, 2026 Andy van Wezel
#
# The disassembly gate (TESTING.md section 5). Counts the conditional branches of every
# function of a built binary that handles secrets, prints them as a report, and fails if a function
# that must be free of them has one, or if a function of the phrase normaliser holds a division
# instruction (a division takes a time that depends on its operands on many CPUs, and Valgrind does
# not see that). Whether a branch depends on a secret cannot be seen in the
# disassembly (a loop over a public length branches, and so does any bounds check), so only the
# functions listed in MUST_BE_BRANCHFREE are enforced; the rest is for the reader, and
# test/ct_valgrind.cpp is the check that sees data.
#
#   tools/ct_branches.sh <binary>
#
# x86-64 (jcc except jmp; div, idiv) and arm64 (b.cond, cbz, cbnz, tbz, tbnz; udiv, sdiv). Needs objdump for the binary's
# architecture; where it has none the script says so and succeeds.
set -eu
BIN=${1:?usage: ct_branches.sh binary}

# Mangled names of functions that must not contain a conditional branch.
MUST_BE_BRANCHFREE="_Z9hex_digith"
# What the report covers, as extended regular expressions on the mangled names.
# The functions of src/text.cpp that work on a phrase: none of them may divide.
NO_DIVISION='canonical_phrase|phrase_scan|utf16_to_utf8|ct_sort|merge_exchange|_Z9normalizeR|N_1L9decompose|N_1L7compose|N_1L15combining_class|N_1L9ignorable|N_1L4fold|N_1L6encode|N_1L6gather'
REPORT="Des|Aes128|aes_hw|Sha512|Hmac512|Blake2b|blake2b_long|ct_equal|hex_digit|has_weak_key|SillyDesCipher|SillyAesCipher|quarter_shuffle|pad256|pad64|derive_keys|length_mask|$NO_DIVISION"

OBJDUMP=${OBJDUMP:-objdump}
if ! command -v "$OBJDUMP" >/dev/null 2>&1; then echo "ct_branches: no objdump, nothing checked"; exit 0; fi
DUMP=$("$OBJDUMP" -d --no-show-raw-insn -w "$BIN" 2>&1) || true
if ! grep -q '^[0-9a-f]* <' <<<"$DUMP"; then echo "ct_branches: objdump cannot read this binary, nothing checked"; exit 0; fi

COUNTS=$(awk '
  /^[0-9a-f]+ <.*>:$/ { fn = $2; gsub(/[<>:]/, "", fn); count[fn] = 0; insns[fn] = 0; divs[fn] = 0; next }
  fn != "" && /^ +[0-9a-f]+:/ {
    insns[fn]++
    op = $2
    if (op ~ /^(b\.[a-z]+|cbz|cbnz|tbz|tbnz)$/ || (op ~ /^j[a-z]+$/ && op != "jmp")) count[fn]++
    if (op ~ /^(div|idiv)[bwlq]?$/ || op ~ /^(udiv|sdiv)$/) divs[fn]++
  }
  END { for (f in count) printf "%d %d %s %d\n", count[f], insns[f], f, divs[f] }
' <<<"$DUMP" | sort -k3)

printf '%-8s %-8s %-9s %s\n' branches insns divisions function
awk -v re="$REPORT" '$3 ~ re { printf "%-8d %-8d %-9d %s\n", $1, $2, $4, $3 }' <<<"$COUNTS"

status=0
for f in $MUST_BE_BRANCHFREE; do
  line=$(awk -v f="$f" '$3 == f' <<<"$COUNTS")
  if [ -z "$line" ]; then echo "ct_branches: $f is not in the binary (inlined or renamed?); not checked"; continue; fi
  n=${line%% *}
  if [ "$n" != 0 ]; then echo "FAIL: $f has $n conditional branches and must have none"; status=1; fi
done
# The normaliser: no division in any of its functions. The control is the rest of the binary, which
# divides somewhere; if no division is seen at all, the rule has seen nothing.
checked=$(awk -v re="$NO_DIVISION" '$3 ~ re' <<<"$COUNTS" | wc -l)
total=$(awk '{ n += $4 } END { print n + 0 }' <<<"$COUNTS")
if [ "$checked" = 0 ]; then echo "FAIL: no function of the phrase normaliser is in the binary (renamed?)"; status=1; fi
if [ "$total" = 0 ]; then echo "FAIL: no division instruction is seen anywhere in the binary, so the rule for the normaliser is blind"; status=1; fi
awk -v re="$NO_DIVISION" '$3 ~ re && $4 > 0 { printf "FAIL: %s has %d division instructions and must have none\n", $3, $4; bad = 1 } END { exit bad }' <<<"$COUNTS" || status=1
[ "$status" = 0 ] && echo "ok: the functions that must be free of conditional branches are, and the $checked functions of the phrase normaliser hold no division"
exit $status
