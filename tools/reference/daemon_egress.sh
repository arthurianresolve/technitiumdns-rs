#!/usr/bin/env bash
# Run only inside the disposable CI network namespace.
set -euo pipefail
[[ $(readlink /proc/self/ns/net) != "$1" ]]
uid=$2 gid=$3 sync=$4
group_flag=--clear-groups
drop_caps=()
if [[ $uid == 0 && $gid == 0 ]]; then
    # A disposable user namespace maps root back to the invoking host user.
    # Its setgroups syscall is disabled; keep groups and drop namespace caps.
    group_flag=--keep-groups
    drop_caps=(--bounding-set=-all)
fi
ip link set lo up
addresses() {
    ip -4 addr "$1" 192.0.2.77/32 dev lo
    ip -6 addr "$1" 2001:db8::77/128 dev lo
}
addresses add
if [[ -n ${5:-} ]]; then
    driver=(tools/transport/dnscrypt/egress.py target/debug/tdnsd "$5")
else
    driver=(tools/reference/replay_resolver_service.py target/debug/tdnsd)
fi
setpriv --reuid="$uid" --regid="$gid" "$group_flag" "${drop_caps[@]}" --no-new-privs \
    python3 -Bu "${driver[@]}" "$sync" &
child=$!
for phase in remove restore; do
    while [[ ! -e "$sync/$phase" ]]; do
        kill -0 "$child" || { wait "$child"; exit 1; }
        sleep 0.02
    done
    if [[ $phase == remove ]]; then addresses del; else addresses add; fi
    # Send the acknowledgement with the runner's permissions.
    setpriv --reuid="$uid" --regid="$gid" "$group_flag" "${drop_caps[@]}" --no-new-privs touch "$sync/$phase.done"
done
wait "$child"
