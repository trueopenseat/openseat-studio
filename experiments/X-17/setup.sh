#!/bin/bash
# Makes the two accounts and puts the programs where both can run them. As
# root. `setup.sh remove` takes everything away again.
#   TARGET  the cargo target directory with the built programs
#   OPENSSH a directory with ssh, scp and sftp of another release (optional)
set -eu
ROOT=/opt/x17
case ${1:-} in
remove)
  for u in x17ana x17posix; do pkill -KILL -u $u || true; done
  sleep 0.2
  for u in x17ana x17posix; do userdel -r $u 2>/dev/null || true; done
  rm -rf $ROOT
  exit;;
esac
mkdir -p $ROOT/bin $ROOT/openssh $ROOT/run
for u in x17ana x17posix; do
  id $u >/dev/null 2>&1 || useradd -m -s /bin/bash $u
  chmod 700 /home/$u
done
install -m 755 "$TARGET"/debug/{studio,agent,openseat-studio} $ROOT/bin
[ ! -e "$TARGET/debug/agent-next" ] || install -m 755 "$TARGET/debug/agent-next" $ROOT/bin
[ -z "${OPENSSH:-}" ] || install -m 755 "$OPENSSH"/{ssh,scp,sftp} $ROOT/openssh
install -d -m 700 -o x17posix -g x17posix $ROOT/run
