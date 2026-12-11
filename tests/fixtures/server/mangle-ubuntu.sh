#!/bin/sh
# Years of hand changes, compressed: what someone might do over SSH to an Ubuntu 24.04 box.
# The end-to-end test runs this in a container, snapshots it, and checks the generated deploy
# rebuilds the same state in a fresh container.
set -eu
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
apt-get install -y -qq --no-install-recommends nginx cron curl ca-certificates python3-venv \
    sudo locales jq >/dev/null
apt-mark hold jq >/dev/null

sed -i 's/worker_connections 768/worker_connections 2048/' /etc/nginx/nginx.conf
echo 'server_tokens off;' > /etc/nginx/conf.d/hardening.conf
cat > /etc/nginx/sites-available/app <<'EOF'
server {
    listen 80;
    server_name app.example.com;
    location / {
        proxy_pass http://127.0.0.1:8000;
    }
}
EOF
ln -s /etc/nginx/sites-available/app /etc/nginx/sites-enabled/app
rm /etc/nginx/sites-enabled/default

groupadd -g 1500 deployers
useradd -m -u 1501 -G deployers,sudo -s /bin/bash deploy
mkdir -p /home/deploy/.ssh
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBbzGlqd2W1bbYB5GOR0oB2dZeoq8cB9gS3o3sQ4GZQq deploy@laptop' \
    > /home/deploy/.ssh/authorized_keys
chown -R deploy:deploy /home/deploy/.ssh
chmod 700 /home/deploy/.ssh
chmod 600 /home/deploy/.ssh/authorized_keys
echo "alias ll='ls -alF --color=auto'" >> /home/deploy/.bashrc
echo 'deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app' > /etc/sudoers.d/deploy
chmod 440 /etc/sudoers.d/deploy

useradd -r -d /opt/app -s /usr/sbin/nologin app
mkdir -p /opt/app/releases /srv/uploads
python3 -m venv /opt/app/venv
cat > /opt/app/app.py <<'EOF'
print("hello")
EOF
chown -R app:app /opt/app /srv/uploads

printf '#!/bin/sh\nexec sleep infinity\n' > /usr/local/bin/app-server
chmod 755 /usr/local/bin/app-server

cat > /etc/systemd/system/app.service <<'EOF'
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
EOF
ln -s /etc/systemd/system/app.service /etc/systemd/system/multi-user.target.wants/app.service
rm /etc/systemd/system/timers.target.wants/motd-news.timer
ln -s /dev/null /etc/systemd/system/apt-daily-upgrade.timer
rm /etc/systemd/system/timers.target.wants/apt-daily-upgrade.timer

echo '30 2 * * * /usr/local/bin/app-backup' | crontab -u deploy -
cat > /etc/cron.d/app-cleanup <<'EOF'
0 4 * * * app find /srv/uploads -mtime +30 -delete
EOF

echo 'vm.swappiness = 10' > /etc/sysctl.d/60-app.conf

ln -sf /usr/share/zoneinfo/Europe/London /etc/localtime
echo Europe/London > /etc/timezone

sed -i 's/^# en_GB.UTF-8 UTF-8/en_GB.UTF-8 UTF-8/' /etc/locale.gen
locale-gen >/dev/null

cat > /usr/local/bin/app-backup <<'EOF'
#!/bin/sh
tar -czf /var/backups/uploads.tar.gz /srv/uploads
EOF
chmod 755 /usr/local/bin/app-backup

update-alternatives --set pager /bin/more >/dev/null
