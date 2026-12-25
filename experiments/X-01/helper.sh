#!/bin/bash
# Part 6: the same driver inside a unit with the helper's directives.
. /root/fn.sh; clean; mkdir -p /var/lib/openseat-studio-helper; echo 'sleep 1000' >/root/plan-idle.sh; cp /root/plan-idle.sh /run/openseat-studio/plan
HP="-p CapabilityBoundingSet=CAP_CHOWN\ CAP_FOWNER\ CAP_DAC_OVERRIDE"
h() { systemd-run -q --pipe --wait -p "CapabilityBoundingSet=CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE" -p ProtectSystem=strict -p "ReadWritePaths=/run/openseat-studio /var/lib/openseat-studio-helper -/home" -p PrivateTmp=yes -p PrivateNetwork=yes -p IPAddressDeny=any -p RestrictAddressFamilies=AF_UNIX -p RestrictNamespaces=yes -p SystemCallFilter=@system-service -p NoNewPrivileges=yes "$@"; }
sec "helper sandbox: start, list, stop, directory lookup, shadow, readback, journal"
h $P/launch start user=studio-test-dir handle=$H gen=1 type=exec deny=1 cpu=50 max=256000000 tasks=64 plan=/run/openseat-studio/plan
h $P/launch list
h $P/resolve studio-test-dir nix; h $P/resolve studio-test-1 nix
h sh -c 'grep -c "^studio-test-1:" /etc/shadow; cat /sys/fs/cgroup/openseat.slice/openseat-studio.slice/*/memory.max; journalctl -q -o cat -n 1 -u "openseat-studio-s-*"; cat /run/openseat-studio/s/*/bootstrap.json; echo; ls -ld /run/openseat-studio/s/*'
h $P/launch stop $(unit 1) 30; h sh -c "rm -r /run/openseat-studio/s/$H-g1 && echo directory removed"; clean
