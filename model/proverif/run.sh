#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# run.sh [name...]: build each variant with cpp and run proverif 2.05 on it; results in out/<name>.log
# PV points at the proverif 2.05 binary
set -u
cd "$(dirname "$0")"
PV=${PV:-proverif}
TMO=${TMO:-900}
mkdir -p out

# name|template|cpp flags
# phased runs (time as phases, A3). grow variants with phases are SLOW (hours: proverif saturates per query);
# they run only when named. the _np runs drop the phases (every interleaving, a superset of behaviours).
VARIANTS='
base_L|base|-DCOMP_L
base_D|base|-DCOMP_D
c1a_L|base|-DSC_C1A -DCOMP_L
mut_c1drop|base|-DSC_C1A -DMUT_C1DROP -DCOMP_L
mut_keyed|base|-DCOMP_D -DMUT_KEYED
mut_again|base|-DCOMP_L -DMUT_AGAIN
base_honest|base|-DHONEST_L -DCOMP_X -DREQ_PUBLIC -DNOPHASE
mut_nopktsig|base|-DHONEST_L -DCOMP_X -DREQ_PUBLIC -DNOPHASE -DMUT_NOPKTSIG
mut_nopkttlsig|base|-DHONEST_L -DCOMP_X -DREQ_PUBLIC -DNOPHASE -DMUT_NOPKTSIG -DMUT_NOTLSIG
mut_nosigs_noc5|base|-DHONEST_L -DCOMP_X -DREQ_PUBLIC -DNOPHASE -DMUT_NOPKTSIG -DMUT_NOTLSIG -DMUT_NOC5
base_L_np|base|-DCOMP_L -DNOPHASE
base_D_np|base|-DCOMP_D -DNOPHASE
c1a_L_np|base|-DSC_C1A -DCOMP_L -DNOPHASE
mut_c1drop_np|base|-DSC_C1A -DMUT_C1DROP -DCOMP_L -DNOPHASE
mut_keyed_np|base|-DCOMP_D -DMUT_KEYED -DNOPHASE
mut_again_np|base|-DCOMP_L -DMUT_AGAIN -DNOPHASE
grow_drop_np|grow|-DCOMP_L -DNOPHASE
grow_keep_check_np|grow|-DCOMP_L -DKEEP_RECORDS -DNOPHASE
mut_grow_nocheck_np|grow|-DCOMP_L -DKEEP_RECORDS -DMUT_NOCHECK -DNOPHASE
growp2_keep_check_np|grow|-DCOMP_L -DKEEP_RECORDS -DSC_P2 -DNOPHASE
'
SLOW='
grow_drop|grow|-DCOMP_L
grow_keep_check|grow|-DCOMP_L -DKEEP_RECORDS
mut_grow_nocheck|grow|-DCOMP_L -DKEEP_RECORDS -DMUT_NOCHECK
growp2_keep_check|grow|-DCOMP_L -DKEEP_RECORDS -DSC_P2
'

want=("$@")
list="$VARIANTS"
[ ${#want[@]} -gt 0 ] && list="$VARIANTS$SLOW"
echo "$list" | while IFS='|' read -r name tpl flags; do
  [ -z "$name" ] && continue
  if [ ${#want[@]} -gt 0 ]; then
    hit=0; for w in "${want[@]}"; do [ "$w" = "$name" ] && hit=1; done
    [ $hit = 1 ] || continue
  fi
  cpp -P -w $flags "$tpl.m.pv" > "out/$name.pv" || { echo "$name: cpp failed"; continue; }
  start=$(date +%s)
  ( cd out && timeout "$TMO" "$PV" "$name.pv" < /dev/null > "$name.log" 2>&1 )
  rc=$?
  end=$(date +%s)
  echo "== $name ($flags) rc=$rc $((end-start)) s"
  grep -E '^Query|^RESULT .*cannot|Error|error' "out/$name.log" | grep -v '^RESULT' | sed 's/^/  /'
  grep -E 'cannot be proved|Error' "out/$name.log" | head -3 | sed 's/^/  !! /'
done
