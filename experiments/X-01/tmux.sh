#!/bin/bash
# Part 7: tmux 3.4 while a user manager of the person runs (DL-316).
. /root/fn.sh; clean; loginctl enable-linger studio-test-1; sleep 5; systemctl is-active user@1000; ls -l /run/user/1000/bus; tmux -V
tm() { # prefix of the tmux command
cat <<S
cd; rm -f userbus; export TERM=xterm-256color; sleep 1000 | script -qfc "$1 tmux -u -S \$OPENSEAT_STUDIO_RUNTIME_DIR/tmux.sock -f /dev/null start-server \\; set-option -g prefix None \\; set-option -g status off \\; set-option -g mouse on \\; set-option -s escape-time 10 \\; set-option -g history-limit 50000 \\; set-option -g default-terminal screen-256color \\; new-session -A -s studio env -u TMUX -u TMUX_PANE -u DBUS_SESSION_BUS_ADDRESS /bin/bash -l" /dev/null >/dev/null 2>&1 &
sleep 6; T="tmux -S \$OPENSEAT_STUDIO_RUNTIME_DIR/tmux.sock"; echo "agent  \$(cat /proc/\$PPID/cgroup)"
S=\$(\$T list-panes -F '#{pane_pid}'); echo "server \$(cat /proc/\$(\$T display -p '#{pid}')/cgroup)"; echo "shell  \$S \$(cat /proc/\$S/cgroup)"
\$T send-keys -t studio 'sleep 777 & systemctl --user is-system-running > ~/userbus; echo "D=\$DBUS_SESSION_BUS_ADDRESS" >> ~/userbus' Enter; sleep 4; cat ~/userbus; sleep 1000
S
}
run() { sec "$1"; tm "$2" >/root/plan-tmux.sh; $P/launch start user=studio-test-1 handle=$H gen=1 type=exec tasks=100 $3 plan=/root/plan-tmux.sh | tail -1; sleep 16; cat $(rt 1)/product.log
$P/launch stop $(unit 1) 5; sleep 1; echo "left after the stop: $(ps -u studio-test-1 -o pid=,cgroup=,args= --cols 200 | grep -v "systemd\|sd-pam\|dbus-daemon" || echo none)"
pkill -u studio-test-1 -x tmux:\ server; pkill -u studio-test-1 -x bash; pkill -u studio-test-1 sleep; clean; }
run "XDG_RUNTIME_DIR of logind, tmux as it is" ""
run "XDG_RUNTIME_DIR of logind, DBUS_SESSION_BUS_ADDRESS=none" "env DBUS_SESSION_BUS_ADDRESS=none"
install -d -m 700 -o studio-test-1 /run/openseat-studio/user-1000
run "XDG_RUNTIME_DIR of the helper, tmux as it is" "" xdg=/run/openseat-studio/user-1000
run "XDG_RUNTIME_DIR of the helper, DBUS_SESSION_BUS_ADDRESS=none" "env DBUS_SESSION_BUS_ADDRESS=none" xdg=/run/openseat-studio/user-1000
loginctl disable-linger studio-test-1
