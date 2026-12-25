#!/bin/bash
# Part 8: is there a cpu controller to read back when a profile has no cpu limit?
. /root/fn.sh; clean
for a in "max=256000000" "cpu=infinity weight=infinity max=256000000" "cpu=infinity weight=100 max=256000000" "cpu=infinity weight=infinity high=infinity max=infinity tasks=infinity"; do
systemctl stop openseat-studio.slice openseat.slice; sleep 1; sec "launch with $a, no other session"
$P/launch start user=studio-test-1 handle=$H gen=1 type=exec $a >/dev/null; sleep 1; limits $(systemctl show -P ControlGroup $(unit 1)) 2>/dev/null; systemctl show $(unit 1) -p CPUQuotaPerSecUSec,CPUWeight | tr '\n' ' '; clean; done
