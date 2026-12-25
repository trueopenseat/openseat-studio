#!/bin/bash
# Runs in the test host: the server and the helper as small programs in
# units of the specified shape, and helper functions for the experiments.
cat >/etc/systemd/system/openseat-studio.service <<'S'
[Service]
User=openseat-studio
ExecStart=/usr/bin/sleep infinity
S
cat >/etc/systemd/system/openseat-studio-helper.service <<'S'
[Service]
ExecStart=/usr/bin/sleep infinity
CapabilityBoundingSet=CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE
ProtectSystem=strict
ReadWritePaths=/run/openseat-studio -/home
PrivateTmp=yes
PrivateNetwork=yes
IPAddressDeny=any
RestrictAddressFamilies=AF_UNIX
RestrictNamespaces=yes
SystemCallFilter=@system-service
NoNewPrivileges=yes
S
systemctl daemon-reload; systemctl restart openseat-studio openseat-studio-helper
cat >/root/fn.sh <<'S'
P=/opt/probes; CG=/sys/fs/cgroup; H=bbbbbbbbbbbbbbbb
sec() { echo; echo "=== $*"; }
unit() { echo openseat-studio-s-$H-g$1.service; }
rt() { echo /run/openseat-studio/s/$H-g$1; }
clean() { local u s; for u in $(systemctl list-units --all --plain --no-legend 'openseat-studio-s-*' | awk '{print $1}'); do systemctl stop $u; systemctl reset-failed $u 2>/dev/null; done
  for s in $(loginctl list-sessions --no-legend | awk '$3 ~ /studio-test/ {print $1}'); do loginctl terminate-session $s; done; sleep 1; rm -rf /run/openseat-studio/s/*; }
main() { systemctl show -P MainPID $(unit $1); }
cg() { sed 's/^0:://' /proc/$1/cgroup; }
limits() { local f; for f in cgroup.controllers cpu.max cpu.weight memory.high memory.max memory.swap.max pids.max pids.current; do printf '  %s=%s' $f "$(tr '\n' ' ' <$CG$1/$f 2>/dev/null || echo absent)"; done; echo; }
report() { python3 -I -c 'import json,sys
r=json.load(open(sys.argv[1])); a=r["at_start"]
print("  Uid",a["Uid"],"Gid",a["Gid"],"Groups",a["Groups"],"Umask",a["Umask"],"NOFILE",a["NOFILE"],"loginuid",a["loginuid"])
print("  home_write",r["home_write"],"xdg",r["env"].get("XDG_RUNTIME_DIR"),r["xdg_runtime_dir"])
print("  cgroup at start",a["cgroup"]); print("  cgroup after 3s",r["cgroup_after_3s"])
print("  env beyond the list:",{k:v for k,v in r["env"].items() if k not in "HOME USER LOGNAME SHELL PATH LANG XDG_RUNTIME_DIR OPENSEAT_STUDIO_AGENT_BOOTSTRAP OPENSEAT_STUDIO_RUNTIME_DIR OPENSEAT_STUDIO_SESSION_ID OPENSEAT_STUDIO_GENERATION".split()})' $(rt $1)/report.json; }
S
install -m 0755 /opt/probes/agent /usr/lib/openseat-studio/openseat-studio-agent
