import assert from "node:assert/strict";
import { test } from "node:test";

import {
  dtraceAttempts,
  seatbeltAttempts,
  straceAttempts,
} from "./egress-test.js";

test("Seatbelt audit: addresses and the resolver count, other files do not", () => {
  const audit = [
    '{"type":"file-read","target":"/etc/hosts"}',
    '{"type":"network-outbound","target":"*:443"}',
    '{"type":"network-outbound","target":"/private/var/run/mDNSResponder"}',
    '{"type":"network-outbound","target":"/private/var/run/syslog"}',
    "not json",
  ].join("\n");
  assert.deepEqual(seatbeltAttempts(audit), [
    "*:443",
    "/private/var/run/mDNSResponder",
  ]);
});

test("strace log: IP connects and sends and resolver sockets count", () => {
  const log = [
    '7 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ENETUNREACH',
    '7 sendto(4, "x", 1, 0, {sa_family=AF_INET6, sin6_port=htons(53), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "::1", &sin6_addr), sin6_scope_id=0}, 28) = 1',
    '8 connect(5, {sa_family=AF_UNIX, sun_path="/run/systemd/resolve/io.systemd.Resolve"}, 42) = 0',
    '8 connect(6, {sa_family=AF_UNIX, sun_path="/var/run/nscd/socket"}, 110) = -1 ENOENT',
    "8 sendto(7, {nlmsg_len=20}, 20, 0, {sa_family=AF_NETLINK, nl_pid=0}, 12) = 20",
    '9 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 3',
  ].join("\n");
  assert.deepEqual(straceAttempts(log), [
    "192.0.2.1:443",
    "::1:53",
    "/run/systemd/resolve/io.systemd.Resolve",
  ]);
});

test("DTrace log: IP destinations and the resolver socket count", () => {
  const log = [
    "ready",
    "inet 192.0.2.1 443",
    "inet6 00000000000000000000ffffc0000203 9003",
    "inet6 00000000000000000000000000000001 53",
    "unix /private/var/run/mDNSResponder",
    "unix /var/run/syslog",
    "",
  ].join("\n");
  assert.deepEqual(dtraceAttempts(log), [
    "192.0.2.1:443",
    "::ffff:192.0.2.3:9003",
    "0000:0000:0000:0000:0000:0000:0000:0001:53",
    "/private/var/run/mDNSResponder",
  ]);
});
