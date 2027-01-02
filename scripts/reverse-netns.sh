#!/usr/bin/env bash
# Four disposable Linux network namespaces, no changes to host networking.
set -euo pipefail
bin=$(realpath "${1:?pass the path to the s5reverse binary}")
test -x "$bin"
unset PYTHONOPTIMIZE
outer=$(readlink /proc/self/ns/net)
export outer bin
exec unshare -Urn bash -eu -o pipefail <<'LAB'
test "$(readlink /proc/self/ns/net)" != "$outer"
umask 077
lab=$(mktemp -d)
cd "$lab"
cleanup() {
    code=$?
    trap - EXIT
    if ((code)); then tail -n 25 ./*.log 2>/dev/null || true; fi
    for pid in $(jobs -pr); do kill "$pid" 2>/dev/null || true; done
    wait || true
    rm -f -- {a,b}/{self.key,self.crt,peer.crt} echo.py probe.py a.log b.log
    rmdir a b
    cd /
    rmdir "$lab"
    exit "$code"
}
trap cleanup EXIT
mkdir a b
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -days 1 -subj /CN=reverse-a -addext "subjectAltName=IP:192.0.2.10" -addext "extendedKeyUsage=serverAuth" -keyout a/self.key -out a/self.crt
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -days 1 -subj /CN=reverse-b -addext "extendedKeyUsage=clientAuth" -keyout b/self.key -out b/self.crt
cp a/self.crt b/peer.crt
cp b/self.crt a/peer.crt
for name in peer lan1 lan2; do
    unshare -n sleep 140 &
    child=$!
    for _ in {1..100}; do
        if [[ $(readlink "/proc/$child/ns/net") != "$(readlink /proc/self/ns/net)" ]]; then break; fi
        sleep .02
    done
    test "$(readlink "/proc/$child/ns/net")" != "$(readlink /proc/self/ns/net)"
    printf -v "$name" '%d' "$child"
    nsenter -t "$child" -n ip link set lo up
done
b() { nsenter -t "$peer" -n -- "$@"; }
ip link set lo up
ip link add wanA type veth peer name wanB netns "$peer"
ip addr add 192.0.2.10/30 dev wanA
ip link set wanA up
b ip addr add 192.0.2.9/30 dev wanB
b ip link set wanB up
for site in 1 2; do
    remote=$((3-site))
    if ((site==1)); then ns=(); host=$lan1; else ns=(nsenter -t "$peer" -n --); host=$lan2; fi
    lan=(nsenter -t "$host" -n --)
    "${ns[@]}" ip link add site type veth peer name client netns "$host"
    "${ns[@]}" ip link set site up
    "${ns[@]}" ip addr add "10.80.$site.1/24" dev site
    "${ns[@]}" ip addr add "fd80:$site::1/64" dev site nodad
    "${ns[@]}" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
    "${ns[@]}" ip tuntap add dev s5lab mode tun
    "${ns[@]}" ip link set s5lab mtu 1300 up
    "${ns[@]}" ip route add "10.80.$remote.0/24" dev s5lab
    "${ns[@]}" ip -6 route add "fd80:$remote::/64" dev s5lab
    "${lan[@]}" ip link set client up
    "${lan[@]}" ip addr add "10.80.$site.2/24" dev client
    "${lan[@]}" ip addr add "fd80:$site::2/64" dev client nodad
    "${lan[@]}" ip route add "10.80.$remote.0/24" via "10.80.$site.1" mtu 1300
    "${lan[@]}" ip -6 route add "fd80:$remote::/64" via "fd80:$site::1" mtu 1300
done
cat > echo.py <<'PY'
import socketserver,sys,threading
class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        while b:=self.request.recv(4096):
            self.request.sendall(b)
        self.request.sendall(b'end')
class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data,sock=self.request
        sock.sendto(data,self.client_address)
endpoint = (sys.argv[1], 8080)
tcp = socketserver.ThreadingTCPServer(endpoint, TCP)
udp = socketserver.UDPServer(endpoint, UDP)
udp.max_packet_size=65535
threading.Thread(target=tcp.serve_forever,daemon=True).start()
udp.serve_forever()
PY
nsenter -t "$peer" -n -- python3 echo.py 127.0.0.1 &
nsenter -t "$lan2" -n -- python3 echo.py 10.80.2.2 &
cat > probe.py <<'PY'
import os, socket, sys
host = sys.argv[1]
for port in map(int, sys.argv[2:]):
    payload = os.urandom(32000)
    with socket.create_connection((host, port), 5) as s:
        s.sendall(payload)
        s.shutdown(socket.SHUT_WR)
        with s.makefile('rb') as r:
            assert r.read() == payload + b'end'
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as d:
        d.settimeout(4)
        d.connect((host, port))
        for x in [b'', b'abc', payload]:
            d.send(x)
            got = d.recv(65535)
            assert got == x, (port, len(got), len(x))
    print('TCP/UDP echo verified', host, port)
PY
startA(){
    (cd a; exec "$bin" -listen 192.0.2.10:7443 \
        -forward web=127.0.0.1:18080 -forward files=127.0.0.1:18081 \
        -udp-forward clock=127.0.0.1:18080 -udp-forward voice=127.0.0.1:18081 \
        -tun s5lab -local-net 10.80.1.0/24 -peer-net 10.80.2.0/24 \
        -local-net fd80:1::/64 -peer-net fd80:2::/64) >>a.log 2>&1 &
    server=$!
}
startB(){
    (cd b; exec nsenter -t "$peer" -n -- "$bin" -connect 192.0.2.10:7443 \
        -target web=127.0.0.1:8080 -target files=127.0.0.1:8080 \
        -udp-target clock=127.0.0.1:8080 -udp-target voice=127.0.0.1:8080 \
        -tun s5lab -local-net 10.80.2.0/24 -peer-net 10.80.1.0/24 \
        -local-net fd80:2::/64 -peer-net fd80:1::/64) >>b.log 2>&1 &
    client=$!
}
check(){
    for _ in {1..34}; do
        if nsenter -t "$lan1" -n -- ping -q -c 1 -W 1 10.80.2.2 >/dev/null; then break; fi
        kill -0 "$server" "$client"
        sleep .15
    done
    nsenter -t "$lan1" -n -- ping -q -W 2 -c 3 -i .1 -s 1272 -M do 10.80.2.2
    nsenter -t "$lan2" -n -- ping -q -W 2 -c 3 -i .1 -6 -s 1252 -M do fd80:1::2
    python3 probe.py 127.0.0.1 18080 18081
    nsenter -t "$lan1" -n -- python3 probe.py 10.80.2.2 8080
}
startB
sleep .5
startA
check
echo 'Interrupting the authenticated path'
test -n "$(ss -H -4 -t -n state established sport = :7443)"
ss -K -4 -t state established sport = :7443 >/dev/null
check
echo 'Restarting the publisher'
kill -TERM "$client"; wait "$client"
startB
check
echo 'Restarting the listener'
kill -TERM "$server"; wait "$server"
startA
check
kill -TERM "$server" "$client"
wait "$server"; wait "$client"
cat a.log b.log
echo 'All checks passed'
LAB
