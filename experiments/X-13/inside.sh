#!/bin/sh
# Runs in the session container, first by the shell of the pod and then as the
# product that the agent of the product starts.
say() { printf '  %-34s %s\n' "$1" "$(eval "$2" 2>&1 | tr '\n' ' ' | cut -c1-200)"; }
cd "$HOME" || exit 1
say id id
say "whoami, HOME, USER, SHELL" 'echo "$(whoami) $HOME $USER $SHELL"'
say "getent passwd, own uid" 'getent passwd $(id -u) || grep ":$(id -u):" /etc/passwd'
say "getent group, own gid" 'getent group $(id -g) || grep ":$(id -g):" /etc/group'
say "users of the image" 'for u in root nobody sshd; do grep "^$u:" /etc/passwd; done'
say "entries for the own uid and name" 'grep -c ":$(id -u):" /etc/passwd; grep -c "^$USER:" /etc/passwd'
command -v python3 >/dev/null && say "python: pwd, grp, home, getpass" 'python3 -I -c "import pwd,grp,os,getpass;u=pwd.getpwuid(os.getuid());print(u.pw_name,u.pw_dir,u.pw_shell,grp.getgrgid(os.getgid()).gr_name,os.path.expanduser(\"~\"+u.pw_name),getpass.getuser(),pwd.getpwnam(\"root\").pw_uid)"'
command -v perl >/dev/null && say "perl getpwuid" 'perl -e "print join q( ),(getpwuid(\$<))[0,2,3,7,8]"'
say "tilde of the shell" 'eval echo "~ ~$USER"'
say "home: owner, mode, write" 'ls -ldn "$HOME"; touch "$HOME/w" && echo written'
say "ssh -G finds the user" 'ssh -G host.example | grep -E "^(user|identityfile) " | head -2'
if [ -n "$SSH_KEY" ]; then
  mkdir -p -m 700 ~/.ssh; printf '%s\n' "$SSH_KEY" >~/.ssh/id_ed25519; chmod 600 ~/.ssh/id_ed25519
  say "ssh to a host" 'ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=60 git-test@$SSH_HOST echo connected as \$USER'
  say "known_hosts is in the home" 'ls -n ~/.ssh/known_hosts'
  rm -rf ~/repo
  say "git clone over ssh" 'git clone -q git-test@$SSH_HOST:repo.git ~/repo && ls ~/repo'
  say "git commit without user.email" 'cd ~/repo && git commit -q --allow-empty -m x; git log -1 --format="%an <%ae>"'
  say "git commit and push" 'cd ~/repo && git config user.email t@example.org && git config user.name T && date >>f && git add f && git commit -qm y && git push -q origin HEAD && git log -1 --format="%an %s"'
fi
say "write to /etc/passwd" 'echo x >>/etc/passwd; chmod 666 /etc/passwd; rm /etc/passwd; mv /etc/passwd /tmp/p; cp /etc/passwd /tmp/p && mv /tmp/p /etc/passwd'
say "write to the root file system" 'touch /x /etc/x /usr/x'
say "write to the agent" 'touch /usr/lib/openseat-studio/x'
say "service account token" 'ls /var/run/secrets/kubernetes.io 2>&1'
