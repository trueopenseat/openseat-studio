#!/bin/bash
# Runs in the test host: the one container that a pull job makes, with and
# without "--cgroups=split", and supplementary groups.
. /root/x10/fn.sh
u=studio-test-1; id=$(id -u $u); linger enable $u; G=$(id -Gn $u | tr ' ' '\n' | sed -n 2p); rm -rf /srv/shared; install -d -m 2770 -g $G /srv/shared
one() { echo "  $*: $(qp $u run --rm --pull=never --userns=keep-id --network=none "$@" 2>&1 | tail -1)"; }
sec "no option for the control group"; one $IMG id -u
sec "split"; one --cgroups=split $IMG id -u
sec "the agent of the host as the only program"; one --cgroups=split -v $AGENT:$AGENT:ro --entrypoint $AGENT $IMG --version
sec "ready name"; qp $u tag $IMG localhost/openseat-studio-ready:0123456789abcdef; qp $u images --format '{{.Repository}}:{{.Tag}} {{.ID}}'; qp $u image exists localhost/openseat-studio-ready:0123456789abcdef; echo "  exists: exit $?"; qp $u rmi localhost/openseat-studio-ready:0123456789abcdef; qp $u images --format '{{.Repository}}:{{.Tag}} {{.ID}}'
sec "supplementary groups"; one --cgroups=split --group-add keep-groups -v /srv/shared:/srv/shared $IMG sh -c 'id; touch /srv/shared/c && echo wrote'; ls -ln /srv/shared
