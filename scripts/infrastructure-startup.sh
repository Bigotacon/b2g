#!/usr/bin/env bash
set -uo pipefail
umask 077
case "$(hostname -s)" in
 homelab-prod) role=g3; iface=enp3s0;;
 homelab-pi) role=pi; iface=eth0;;
 *) echo "Unknown host"; exit 1;;
esac
sudo -v || exit 1
command -v gh >/dev/null && gh auth status >/dev/null 2>&1 || { echo "Authenticate gh first"; exit 1; }
report=$(mktemp)
fail=0
say(){ printf '%s\n' "$*" | tee -a "$report"; }
check(){ if "$@" >/dev/null 2>&1; then say "PASS: $*"; else say "FAIL: $*"; fail=1; fi; }
say "Infrastructure startup audit: $role"
say "UTC: $(date -u +%FT%TZ)"
for unit in docker tailscaled systemd-resolved; do
 check sudo systemctl enable --now "$unit"
done
for c in adguard-home traefik arcane arcane-agent beszel beszel-agent uptime-kuma adguardhome-sync adguard-home-sync; do
 if sudo docker inspect "$c" >/dev/null 2>&1; then
  check sudo docker update --restart=always "$c"
  if [[ $(sudo docker inspect -f '{{.State.Running}}' "$c") != true ]]; then
   check sudo docker start "$c"
  fi
  say "$(sudo docker inspect -f '{{.Name}} {{.State.Status}} {{.HostConfig.RestartPolicy.Name}}' "$c")"
 else
  say "SKIP: $c absent"
 fi
done
for dns in 192.168.1.172 192.168.1.187; do
 if [[ $(dig @"$dns" beszel.picaro-house.duckdns.org +short +time=3 +tries=1) == 192.168.1.187 ]]; then
  say "PASS: internal DNS $dns"
 else say "FAIL: internal DNS $dns"; fail=1; fi
 if dig @"$dns" google.com +short +time=3 +tries=1 | grep -Eq '^[0-9]+\.'; then
  say "PASS: external DNS $dns"
 else say "FAIL: external DNS $dns"; fail=1; fi
done
if (( fail == 0 )); then
 check sudo tailscale set --accept-dns=false
 if [[ $role == pi ]]; then primary=192.168.1.172; secondary=192.168.1.187; else primary=192.168.1.187; secondary=192.168.1.172; fi
 check sudo resolvectl dns "$iface" "$primary" "$secondary"
 check sudo resolvectl flush-caches
 check timeout 15 resolvectl query beszel.picaro-house.duckdns.org
 check timeout 15 resolvectl query google.com
fi
say "Host DNS runtime only; persistent Netplan not modified."
say "DHCP, media and reboot not modified or tested."
say "Result: $([[ $fail == 0 ]] && echo PASS || echo FAIL)"
path="reports/startup-${role}-$(date -u +%Y%m%dT%H%M%SZ)-$$.txt"
if gh api --method PUT "repos/Bigotacon/b2g/contents/$path" -f message="report: infrastructure startup $role" -f content="$(base64 -w0 "$report")" >/dev/null; then
 echo "Report: https://github.com/Bigotacon/b2g/blob/main/$path"
 rm -f "$report"
else
 echo "Upload failed; local report: $report"
 exit 1
fi
exit "$fail"
