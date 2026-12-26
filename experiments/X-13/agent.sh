#!/bin/sh
# Runs in the session container: the agent of the product, a stand-in for the
# server on a socket, and a product that is inside.sh.
D=/run/openseat-studio B=/usr/lib/openseat-studio
cat >/tmp/plan.json <<J
{"command":["/bin/sh","-c","sh /tmp/inside.sh >/tmp/product.out 2>&1; exit 7"],"env":{},"cwd":"$HOME",
 "listen":{"port":8080},"base_path":"","readiness":{"kind":"http","target":{"port":8080},"path":"/","interval":"1s","timeout":"300s"},
 "files":[],"stop_signal":"SIGTERM","stop_grace":"5s","bridge":null,"busy_probe":null,"session_host":"s.example"}
J
sed -i "s/\"port\":8080/$LISTEN/" /tmp/plan.json
$B/openseat-studio-agent serve --unix $D/server.sock --listen 127.0.0.1:18490 --plan /tmp/plan.json >/tmp/server.out 2>&1 &
sleep 5
material() { printf '{"launch_token":"oss_agl_%s","session_id":"0192f0a0-0000-7000-8000-000000000001","generation":1,"handle":"abcdefghijklmnop","trust_anchor":"","unix_socket":"%s/server.sock"}' "$(printf 'A%.0s' $(seq 43))" $D; }
run() { OPENSEAT_STUDIO_AGENT_BOOTSTRAP=$1 OPENSEAT_STUDIO_RUNTIME_DIR=$D timeout "$2" $B/real-agent; echo "  agent ended: $?"; }
echo "  -- the file as the Secret gives it"; ls -ln /run/openseat-studio-bootstrap/; run /run/openseat-studio-bootstrap/bootstrap.json 20
echo "  -- a file of its own, mode 0600"; umask 077; material >$D/bootstrap.json; run $D/bootstrap.json 240
echo "  -- the server heard"; grep "agent says" /tmp/server.out | grep -v Log | cut -c1-160
echo "  -- the product wrote"; cat /tmp/product.out
