#!/bin/sh
# Years of hand changes, compressed: what someone might do over SSH to a Rocky Linux 9 box.
# The end-to-end test runs this in a container, snapshots it, and checks the generated deploy
# rebuilds the same state in a fresh container.
set -eu

echo 'max_parallel_downloads=10' >> /etc/dnf/dnf.conf
cat > /etc/yum.repos.d/example.repo <<'REPO'
[example]
name=Example vendor repository
baseurl=https://packages.example.com/el/9/$basearch
enabled=0
gpgcheck=1
REPO
# A real server has an SELinux policy; the container image doesn't
dnf install -y -q selinux-policy-targeted >/dev/null
dnf install -y -q nginx cronie sudo jq glibc-langpack-en python3-dnf-plugin-versionlock \
    policycoreutils-python-utils >/dev/null
dnf versionlock add jq >/dev/null
dnf remove -y -q less >/dev/null

sed -i 's/worker_connections 1024/worker_connections 2048/' /etc/nginx/nginx.conf
echo 'server_tokens off;' > /etc/nginx/conf.d/hardening.conf
cat > /etc/nginx/conf.d/app.conf <<'CONF'
server {
    listen 8081;
    server_name app.example.com;
    location / {
        proxy_pass http://127.0.0.1:8000;
    }
}
CONF

groupadd -g 1500 deployers
useradd -m -u 1501 -G deployers,wheel -s /bin/bash deploy
mkdir -p /home/deploy/.ssh
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBbzGlqd2W1bbYB5GOR0oB2dZeoq8cB9gS3o3sQ4GZQq deploy@laptop' \
    > /home/deploy/.ssh/authorized_keys
chown -R deploy:deploy /home/deploy/.ssh
chmod 700 /home/deploy/.ssh
chmod 600 /home/deploy/.ssh/authorized_keys
echo "alias ll='ls -alF --color=auto'" >> /home/deploy/.bashrc
echo 'deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app' > /etc/sudoers.d/deploy
chmod 440 /etc/sudoers.d/deploy

useradd -r -d /opt/app -s /sbin/nologin app
mkdir -p /opt/app/releases /srv/uploads
python3 -m venv /opt/app/venv
cat > /opt/app/app.py <<'APP'
print("hello")
APP
chown -R app:app /opt/app /srv/uploads

printf '#!/bin/sh\nexec sleep infinity\n' > /usr/local/bin/app-server
chmod 755 /usr/local/bin/app-server

cat > /etc/systemd/system/app.service <<'UNIT'
[Unit]
Description=The app
After=network.target

[Service]
User=app
WorkingDirectory=/opt/app
ExecStart=/usr/local/bin/app-server
Restart=always

[Install]
WantedBy=multi-user.target
UNIT
ln -s /etc/systemd/system/app.service /etc/systemd/system/multi-user.target.wants/app.service
rm /etc/systemd/system/timers.target.wants/logrotate.timer
ln -s /dev/null /etc/systemd/system/dnf-makecache.timer
rm /etc/systemd/system/timers.target.wants/dnf-makecache.timer

sed -i 's/^SELINUX=.*/SELINUX=permissive/' /etc/selinux/config
semanage boolean -m --on httpd_can_network_connect
semanage port -a -t http_port_t -p tcp 8081 2>/dev/null || semanage port -m -t http_port_t -p tcp 8081
semanage fcontext -a -t httpd_sys_content_t '/srv/uploads(/.*)?'

echo '30 2 * * * /usr/local/bin/app-backup' | crontab -u deploy -
cat > /etc/cron.d/app-cleanup <<'CRON'
0 4 * * * app find /srv/uploads -mtime +30 -delete
CRON

mkdir -p /etc/sysctl.d
echo 'vm.swappiness = 10' > /etc/sysctl.d/60-app.conf
ln -sf /usr/share/zoneinfo/Europe/London /etc/localtime
echo 'LANG=en_GB.UTF-8' > /etc/locale.conf

cat > /usr/local/bin/app-backup <<'SCRIPT'
#!/bin/sh
tar -czf /var/backups/uploads.tar.gz /srv/uploads
SCRIPT
chmod 755 /usr/local/bin/app-backup

alternatives --set ld /usr/bin/ld.bfd
