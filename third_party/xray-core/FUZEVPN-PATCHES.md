# FuzeVPN copy of Xray-core

This directory is the Go module `github.com/xtls/xray-core` at version
`v1.260327.1-0.20261109052709-676eaf66f8f0` (upstream commit
`676eaf66f8f0`, tag `v26.11.9`), module hash
`h1:p2uoadP+ulClbJ9dn+QioF2SfBqRly6VoKJosHqwcRo=`, with the patches of
`FUZEVPN-PATCHES/` applied. Every other file is the upstream module content,
unchanged. `daemon/go.mod` replaces the module with this directory; only the
service (`fuzevpnd`, package `internal/stealth`) links it, for the Stealth
transport.

Xray-core is licensed under the Mozilla Public License 2.0 (`LICENSE`). The
modified files keep their notices and stay available under MPL-2.0 here, next
to the unmodified ones.

# Local changes

## `xray-udp-queue.patch`

`app/proxyman/inbound/worker.go`, two lines of the UDP inbound that kernel
WireGuard sends its packets to:

- the queue of each UDP session grows from 16 KiB to 1 MiB
  (`pipe.WithSizeLimit`);
- the packet queue of the UDP listener grows from 256 to 2048 packets
  (`udp.HubCapacity`).

Both queues drop packets when they are full (`pipe.DiscardOverflow`). With
the upstream sizes, a WireGuard upload through the envelope collapses: in the
FuzeVPN lab (220 ms path, 50 Mb/s ceiling, no loss), a CUBIC upload fell to
13-14 Mb/s over 30 s (6 Mb/s at the end of the measure), against 46 Mb/s with
WireGuard alone. A build of the same commit without the two lines collapsed
the same way (11.6 Mb/s); with them, 36.6 and 40.7 Mb/s. This is the
symptom of the upstream issue XTLS/Xray-core#7106, on the same code path. No
Xray setting reaches these two values (`policy.levels.N.bufferSize` and
`XRAY_RAY_BUFFER_SIZE` do not). The price, measured on a lossy path: latency
during an upload rises from about 0.25 s to 0.3-0.7 s. The sizes were not
tuned further.

## `xray-reality-no-spider.patch`

`transport/internet/reality/reality.go`, in the REALITY client (`UClient`).

When the server reached at the address of the entry completes the TLS
handshake with a certificate that is valid for the server name, it is not
the REALITY entry but a real site (the entry was replaced or redirected, or
whoever asked for the connection chose it). Upstream then browses that site
over the connection to look like a browser (the "spider"): HTTP/2 requests
whose bodies are read whole (`io.ReadAll`, client without timeout, gzip
decoded by the transport), and every link found is kept in a table of the
process that is never emptied (`maps.maps`). FuzeVPN links this client in
its root service, and any account allowed to connect can name the entry: a
server of its own could fill the memory of the service.

With the patch the connection is closed and the error is returned at once,
before the spider starts; the upstream code stays below, unreachable, to
keep the patch small. Nothing is requested from that server, which sees a
TLS handshake followed by a close. `daemon/internal/stealth` tests it
(`TestRealityFetchesNothingFromARealSite`).

# Updating

1. Pick the new upstream version and resolve its pseudo-version and `h1:`
   hash (`go mod download -json github.com/xtls/xray-core@<commit>`).
2. Replace this directory with the module content (the `Dir` of that
   download, made writable), keep `FUZEVPN-PATCHES.md` and
   `FUZEVPN-PATCHES/`, and `git apply` every patch, without line ending
   conversion (`git -c core.autocrlf=false -c core.eol=lf apply`: Git for
   Windows converts to CRLF by default, and the check of step 4 then fails).
   Refresh a patch that no longer applies, and check that the problem it
   works around still exists.
3. Update the version and hash here, in `tools/check-xray-tree.sh`, in
   `daemon/go.mod` (then `go mod tidy`), and the `core.build` value of
   `tools/build-packages.sh`.
4. Run `tools/check-xray-tree.sh`, the tests of `daemon/internal/stealth`,
   and the licence collection of `tools/build-packages.sh` for the new
   dependencies.
5. The upstream `.gitignore` ignores files of the module
   (`main/distro/debug/debug.go`, `common/buf/data/*.dat`): add the directory
   with `git add -f third_party/xray-core`.
