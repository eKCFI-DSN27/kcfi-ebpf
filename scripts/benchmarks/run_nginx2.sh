#! /bin/bash

set -e

if [ $(pidof nginx | wc -w) -gt 0 ]; then
    nginx -s stop
fi

# create nginx log file, if not exists
if [ ! -d /var/log/nginx ]; then
    sudo mkdir -p /var/log/nginx
fi
if [ ! -f /var/log/nginx/error.log ]; then
    sudo touch /var/log/nginx/error.log
    sudo chmod 644 /var/log/nginx/error.log
fi

sudo nginx

for pid in `pidof nginx`; do
    sudo taskset -cp 2-3 $pid
    # taskset -cp 4-7 $pid
done

taskset -c 0-1 ab -n 2000000 -c 32 http://127.0.0.1:80/
# taskset -c 0-3 ab -n 10000000 -c 32 localhost:80/


sudo nginx -s stop
