#!/bin/sh
# Accounts for the test machines. Every name and password here is made up for this demo.
set -eu
ssh-keygen -q -t ed25519 -N '' -C demo -f /root/.demo_key
for user in alice bob carol dave erin frank grace heidi; do
    shell=/bin/bash
    [ $user = bob ] && shell=/bin/sh
    useradd -m -s $shell -p '*' $user
    install -d -m 700 -o $user /home/$user/.ssh
    install -m 600 -o $user /root/.demo_key.pub /home/$user/.ssh/authorized_keys
    touch /home/$user/.hushlogin
done
echo 'carol:demo-remote-7731' | chpasswd
echo 'dave:demo-local-5512' | chpasswd
adduser --quiet carol sudo
adduser --quiet dave sudo
