#!/bin/bash
# Runs in the test host: makes the base image as the person and puts it into
# the registry on the loopback.
. /root/x10/fn.sh
u=studio-test-1
sec "first Podman command of this person"; time qp $u info -f '{{.Store.GraphRoot}} {{.Store.RunRoot}} {{.Store.GraphDriverName}} {{.Host.CgroupManager}} {{.Host.CgroupControllers}} {{.Host.Security.Rootless}} {{.Host.OCIRuntime.Name}} {{.Host.DatabaseBackend}}'
loginctl enable-linger $u; sleep 3; sec "with linger"; qp $u info -f '{{.Store.GraphRoot}} {{.Store.RunRoot}} {{.Store.GraphDriverName}} {{.Host.CgroupManager}} {{.Host.CgroupControllers}} {{.Host.Security.Rootless}} {{.Host.OCIRuntime.Name}} {{.Host.DatabaseBackend}}'
cp /root/x10/ubuntu-base-*.tar.gz /var/tmp/base.tar.gz; chmod 644 /var/tmp/base.tar.gz
time qp $u import -q -c 'USER www-data' /var/tmp/base.tar.gz 127.0.0.1:5000/base:1
time qp $u push -q 127.0.0.1:5000/base:1
qp $u images
rm /var/tmp/base.tar.gz
