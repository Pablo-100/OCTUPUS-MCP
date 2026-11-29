#!/bin/sh
# Force brute SSH de demonstration. La cible est figee : la victime du labo.
for i in $(seq 1 12); do
  echo "tentative $i : admin@web01"
  sshpass -p "wrong$i" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 \
    admin@web01 true || true
  sleep 1
done
