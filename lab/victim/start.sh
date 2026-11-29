#!/bin/sh
set -e
CONF=/var/ossec/etc/ossec.conf

# Pas d'audits de configuration ni d'inventaire : leurs alertes noieraient la demo.
sed -i '/<sca>/,/<\/sca>/ s|<enabled>yes</enabled>|<enabled>no</enabled>|' "$CONF"
sed -i '/<rootcheck>/,/<\/rootcheck>/ s|<disabled>no</disabled>|<disabled>yes</disabled>|' "$CONF"
sed -i '/<wodle name="syscollector">/,/<\/wodle>/ s|<disabled>no</disabled>|<disabled>yes</disabled>|' "$CONF"

if ! grep -q '/var/log/auth.log' "$CONF"; then
  cat >> "$CONF" <<'EOF'
<ossec_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/auth.log</location>
  </localfile>
</ossec_config>
EOF
fi

sed -i '/imklog/s/^/#/' /etc/rsyslog.conf
touch /var/log/auth.log
chown syslog:adm /var/log/auth.log
rm -f /run/rsyslogd.pid
rsyslogd

mkdir -p /run/sshd
ssh-keygen -A
/usr/sbin/sshd

/var/ossec/bin/wazuh-control start
exec tail -F /var/ossec/logs/ossec.log
