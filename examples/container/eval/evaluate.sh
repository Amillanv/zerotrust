#!/bin/sh
good=$(/usr/bin/paste -d' ' data/labels/y.txt outputs/pred.txt | /usr/bin/awk '$1==$2{n++} END{print n+0}')
echo "correct=$good of 4"
[ "$good" -ge 4 ] && exit 0; exit 10
