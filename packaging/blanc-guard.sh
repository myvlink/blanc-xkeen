#!/opt/bin/sh
[ -f /opt/etc/blanc-xkeen/guard.enabled ] || exit 0
case "$table" in
    filter|"") ;;
    mangle) [ -f /opt/etc/blanc-xkeen/boot.enabled ] || exit 0 ;;
    *) exit 0 ;;
esac
case "${type:-$family}" in
    iptables|ip6tables|inet|inet6|ipv4|ipv6|4|6|"") ;;
    *) exit 0 ;;
esac
exec /opt/etc/init.d/S04blanc-guard start
