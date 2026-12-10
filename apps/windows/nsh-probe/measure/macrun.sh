#!/bin/bash
# macrun.sh <label> <launch cmd...>: launch, time to window, footprint shown@20s, hide (probe hook) / measure hidden@45s, CPU+wakeups 60 s.
L=$1; shift
pkill -x SegueNsh; pkill -x Segue; sleep 1
t0=$(python3 -c 'import time;print(int(time.time()*1000))')
"$@" >/tmp/mm/$L.out 2>&1 &
sleep 0.05; pid=$(pgrep -nx SegueNsh || pgrep -nx Segue)
while [ -z "$pid" ]; do sleep 0.01; pid=$(pgrep -nx SegueNsh || pgrep -nx Segue); done
ms=$(/tmp/mm/onscreen $pid 10000)
echo "$L pid=$pid launch->window ${ms} ms (after pid seen)"
sleep 20; echo "$L shown: $(footprint -p $pid | sed -n 2p | sed 's/.*Footprint/Footprint/')"
sleep 25; echo "$L t=45s: $(footprint -p $pid | sed -n 2p | sed 's/.*Footprint/Footprint/')"
c0=$(ps -o cputime= -p $pid); top -l 2 -s 30 -stats pid,cpu,idlew,csw -pid $pid | tail -1 | sed "s/^/$L top(30s,cpu idlew wakes): /"
echo "$L cputime $c0 -> $(ps -o cputime= -p $pid)"
echo "$L t~80s: $(footprint -p $pid | sed -n 2p | sed 's/.*Footprint/Footprint/')"
