#! /bin/bash

sudo systemctl start nginx

for pid in `pidof nginx`; do
    sudo taskset -cp 4-7 $pid
done

taskset -c 0-3 ab -n 10000000 -c 32 localhost:80/


sudo systemctl stop nginx
