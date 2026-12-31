# rusty_esp_iroh — ledger

Every number a README or plan claims lives here first, with how it was taken.
Discipline: external oracle before self-metric; nothing on a chip is claimed
until a chip ran it.

## N0 — the protocols and a node on the host (2026-09-01)

Machine: Windows 11, Rust 1.98.0 stable, iroh 1.1.0, rustls 0.23 with the
rustls-rustcrypto provider (`feature-flag-algorithms-v0.0.2` branch), relay
disabled, node and client in one process over loopback.

| gate | result |
|---|---|
| unit tests, `rusty_esp_iroh-core` | **18** pass |
| unit tests, `rusty_esp_iroh-host` (crypto provider shape, identity) | **3** pass |
| `tests/loopback.rs` (below) | **1** pass, 8.5 s |
| clippy `--all-targets -D warnings` (core, host, esp on host), `cargo fmt --check` | clean |
| `riscv32imac-unknown-none-elf` core-only and `alloc` | check green |
| `ring` / `aws-lc-sys` in the graph | **none** — `iroh` with `default-features = false`, our provider |
| `-host` with `--features relay`: check, clippy `-D warnings`, unit tests (2026-09-02) | clean, 3 pass — compiled, no relay dialled |

### The loopback run

A `Node` (four ALPNs) and three `Client`s — anonymous, a stranger with a key,
the owner — on one machine:

| step | result |
|---|---|
| `janus/echo/1`, a fresh QUIC connection each call | first 34.5 ms; then min **19.9 ms**, median 20.5 ms over 10 |
| `Ping`, `Manifest` without an assertion | answered; the manifest signature verifies under the device DID (`verify_manifest`) |
| `Telemetry` without an assertion | `Error(Unauthorized)` |
| `Telemetry` from a stranger with a valid assertion | `Error(Denied)` |
| a stranger presenting the owner's adoption | `Error(Denied)` |
| the owner's `Adopt` (320-byte adoption, roster v3) | `Adopted { roster_version: 3 }`; `Telemetry` now answered; the stranger still `Denied` |
| the owner re-adopting with roster v2 (rotation went backwards) | `Error(Denied)` |
| `mata-oem-sidecar/rpc/1` `ping` / `status` / `janusTicket` | `mata-oem-sidecar-ok`; `pair=paired`, `model=janus/node`; the ticket parses back to the endpoint id |
| `janus/media/1`, 400 × 900-byte packets at 5 ms as QUIC datagrams | **400 received, 0 lost, 0 reordered**, 360 000 bytes in 6.22 s |
| `janus/media/1`, 100 × 4 000-byte packets as uni-streams | **100 received, 0 lost** |
| node counters | echo 11 · rpc 9 · refused 5 · sidecar 3 · media subscribers 2 · media packets 500 · send errors 0 |

The N0 kill test asked for ten minutes between two laptops; this is one
machine and seconds. The ten-minute run on the Wi-Fi address is below.

## The Xtensa toolchain wall (2026-09-01)

The mesh firmware's first builds stopped inside the compiler, not in Janus
code: esp 1.97.0.0 (rustc 1.97.0-nightly 2026-07-08, Xtensa LLVM) aborts on
`rustls` with `Cannot select: XtensaISD::PCREL_WRAPPER TargetConstantPool …
"u16"` in `NewSessionTicketExtensions::read`. Reproduced with rustls alone in
a scratch crate for `xtensa-esp32s3-espidf` (no IDF needed; ~25 s a variant):

| variant | result |
|---|---|
| 0.23.41, `std+logging+tls12`, opt `s`, codegen-units 1 (the firmware's) | **crash** |
| same, opt `z` | compiles |
| same, opt `s`, codegen-units 16 | compiles |
| same, opt `3` | **crash** (in the same function, different constant) |
| without `tls12`, opt `s` | **crash** |
| rustls 0.23.35, opt `s` | **crash** |

With only rustls at `z` the build still stopped in the compiler; the profile
that builds is `opt-level = "z"` for everything and `lto = false` (fat LTO
re-hits it even at `z`), `codegen-units = 1`, `panic = "abort"`. esp-rs has
published a 1.98.0.0 Xtensa toolchain; whether it fixes this is unmeasured,
and LTO returns when it does.

## The first mesh firmware build (2026-09-02)

`firmware/xiao-s3-sense-idf-mesh`, Windows 11, esp 1.97.0.0 (rustc
1.97.0-nightly, Xtensa LLVM), ESP-IDF v5.5.1 from the global tools dir
(`esp-idf-build.json` → `~/.espressif/esp-idf/v5.5.1`), `espressif/mdns`
1.8, release profile `opt-level = "z"`, `lto = false`, `codegen-units = 1`,
`panic = "abort"`, `build-std-features = ["optimize_for_size"]`, relay off,
`rusty_esp_mid-esp` with `allow-insecure-dev`. Builds and links; no board
has run it.

| measure | value | method |
|---|---|---|
| app image | **4 660 544 B**, 74.08 % of the 6 MiB factory partition | `espflash save-image --chip esp32s3 --flash-size 8mb --partition-table partitions.csv` |
| `.flash.text` / `.flash.rodata` | 3 645 480 B / 894 364 B | `xtensa-esp-elf-size -A` |
| `.iram0.text` / `.dram0.data` / `.dram0.bss` | 88 815 B / 30 420 B / 28 584 B | same |
| ELF with debug info | 10 296 192 B | `ls -l` |
| final link after a source edit | 1 min 50 s | `cargo build --release`, warm target dir |

Symbol census of the ELF (`xtensa-esp-elf-nm -C`): `mdns_init` and
`mdns_service_add` are linked and `advertise_sidecar` is present, so the
`esp_idf_comp_espressif__mdns_enabled` gate resolved true through the `-esp`
crate's embuild `build.rs`; `esp_sntp_init`, `esp_vfs_eventfd_register`, the
`gethostname` shim, 32 `aes_gcm` symbols (the rustcrypto provider), 338
`iroh::endpoint` and 2 503 `rustls::` symbols.

Two build facts worth their line. `gethostname` is the one symbol ESP-IDF
lacks that the graph references (hickory-resolver's `resolv_conf`, linked
even though iroh's DNS is replaced at runtime); the firmware `main.rs`
carries n0's one-line shim (an empty hostname). And cargo prints "patch
`rusty_esp_core` … was not used" three times per build: that is the
`build-std` sysroot graph reading the umbrella's per-repo patches, not the
firmware graph — the lockfile has zero `[[patch.unused]]` rows and
`cargo metadata --locked --filter-platform=xtensa-esp32s3-espidf` passed 8
of 8 runs (the wall in mission plan §8 is closed for this firmware).

n0's blog figures for their examples are 3.6–4.35 MB with fat LTO and
`opt-level = "s"`; this image is 4.66 MB without LTO, with the mDNS
component and the mID crates on top.

## The ten-minute run on the Wi-Fi address (2026-09-02)

The N0 kill test asks for ten minutes between two laptops. There is one
laptop, so this is the honest substitute: the `node` and `client` examples as
two processes on this machine, the node advertising **only the Wi-Fi
adapter's address** (`[192.168.0.224:61156]`, not loopback), the client subscribing to
`janus/media/1` for 600 s with the synthetic 10 packet/s source (900 B
payloads). Method: `cargo build --release --examples`, then
`node.exe 192.168.0.224` and `client.exe <ticket> media 600`; the counters
are the client's `LossCounter` and the node's own counters, both printed by
the examples.

| measure | value |
|---|---|
| duration | 600 s |
| packets received | **5 496** |
| packets lost (sequence gaps) | **0** |
| packets reordered | 0 |
| payload bytes | 4 946 400 |
| rate seen by the client | 9.2 pkt/s |
| node: subscribers · packets sent · send errors | 1 · 5 481 · 0 |

Two processes on one host do not exercise a radio, a switch or a second
clock; what they exercise is the endpoint, the framing, the sequence
accounting and the subscription lifetime over ten real minutes on a real
interface address. The two-laptop row stays in
`docs/plans/hardware-verify.md`.

## N2 host half - real MJPEG over `janus/media/1` (2026-09-02)

Two media sources that carry JPEG frames (`rusty_esp_iroh-host::mjpeg`):
`DirSource` (every `.jpg` in a directory, looped at a rate) and, behind the
`mjpeg` feature, `HttpMjpegSource` (J1's `multipart/x-mixed-replace` stream
pulled over TCP through `rusty_esp_video`'s reader and republished frame by
frame: the node as the bridge a Pi is in front of a camera). The node now
runs every subscriber's source on a blocking thread with a short channel,
so a source that blocks cannot hold the executor, and a frame larger than a
datagram travels as one uni stream up to `alpn::MAX_MEDIA_PACKET` (256 KiB).
The `client` example writes `mjpg` packets to a directory and reports the
receiver's frame rate against the source's timestamps.

All three runs below are node and client(s) as separate processes on this
machine, the node advertising only the Wi-Fi adapter's address
(192.168.0.224). The source for the first two is 50 JPEGs of
ffmpeg's `testsrc` at 320x240 (432 791 bytes), looped at 10 fps.

### One subscriber, frames to disk, 60 s

| measure | value |
|---|---|
| packets received · lost · reordered | **591 · 0 · 0** |
| frames written | **591** |
| receiver fps · source fps (from packet timestamps) | **9.85 · 10.00** |
| bytes · largest frame | 5 116 804 · 8 972 B |
| node: subscribers · packets at its last report · send errors | 1 · 569 · 0 |

Byte identity, in a second 20 s run of the same source: every one of
the **198** frames written equals the source file it came from
(frame `k` against file `k mod 50`, `cmp`), **0 different**.

### Two subscribers at once, 60 s

The second client starts two seconds after the first.

| | client A | client B |
|---|---|---|
| packets received · lost · reordered | 593 · 0 · 0 | 596 · 0 · 0 |
| receiver fps · source fps | 9.88 · 10.00 | 9.93 · 10.00 |
| frames received · written to disk | 593 · 479 | 596 · 459 |

Node: 2 subscribers, 1 150 packets at its last report,
0 send errors. The first subscriber's rate did not move when the
second joined. The frames received are complete on both; the shortfall in
"written" is `std::fs::write` failing on this Windows host with two
processes each creating ten files a second into their own directories, not
the transport (one writer alone wrote every frame, above).

### The HTTP bridge: `mjpeg_server` → node → client, 30 s

`rusty_esp_video-esp`'s `mjpeg_server` example (colour bars, 320x240, 15
fps, `rusty_jpeg` quality 80) on `127.0.0.1:8090`, pulled by the node with
`JANUS_MJPEG_URL` (feature `mjpeg`) and republished.

| measure | value |
|---|---|
| packets received · lost · reordered | **482 · 0 · 0** |
| receiver fps · source fps (from the stream's `X-Timestamp`) | **16.06 · 16.05** |
| frames written · largest | 482 · 6 015 B |
| first and last written frame probe | mjpeg,320,240 / mjpeg,320,240 |
| node: subscribers · packets · send errors | 1 · 482 · 0 |

## N5 and N3 host halves (2026-09-02)

### N5 — OTA over iroh

`ota::OtaManifest` is what a maker signs: model, firmware string, chip tag,
image length, SHA-256 and the maker's DID, length-prefixed under a domain
separator, a low-s P-256 signature over the hash. The device checks, in
this order and all before a byte: owner (the RPC rule), `ota` declared
available in its own manifest, a trusted maker configured, that maker,
this chip, this model, the size, the signature under the maker's key (the
DID carries it). Then `OtaReady`, the bytes into the inactive slot through
the `OtaSink` seam with SHA-256 running, the length and digest against the
manifest, and only then the slot becomes the boot slot. `MemorySlots` is
the host's two-slot model with `esp-ota`'s rule: a new image that is not
marked valid before the next boot rolls back.

| Gate (host, loopback) | Result |
|---|---|
| Every lie named: no maker → `NoMaker`, another maker → `WrongMaker`, other chip / model, a forged firmware string or a flipped signature byte → `BadSignature`, an over-size manifest → `TooLarge` | pass |
| A session streams 40 000 bytes in chunks, verifies, commits; the running image is untouched until `boot()`; an unvalidated boot rolls back, a validated one stays | pass |
| Tampered bytes → `DigestMismatch`; short → `LengthMismatch`; a byte too many → `LengthMismatch`; a power cut after 12 000 bytes → `SinkFailed`; in every case the running image byte-identical and nothing pending; the retry commits; a slot too small → `TooLarge` | pass |
| Over the link: anonymous → `Unauthorized`, a stranger → `Denied`, `Ota` on `janus/rpc/1` → `Unsupported`; owner + bad signature / wrong maker / chip / model / tampered image / power cut at 70 000 of 200 000 bytes → each refused by name, slot unchanged; the good image → `Committed { firmware: "1.5.0" }`, `last_ota()` says so, boot reports `1.5.0`, rollback without validation, stays with it; counters 2 committed / 6 refused | pass |
| No `ota` capability → `NoOtaCapability`; capability but no maker → `NoMaker`; nothing pending either way | pass |
| C2 over the link: `Client::time` gives a known `WallOffset` with a finite, positive error bound | pass |

`-esp::EspOtaSink` is the same seam over ESP-IDF's `esp_ota_begin` /
`esp_ota_write` / `esp_ota_end` / `esp_ota_set_boot_partition`, with
`mark_running_valid` for the freshly booted image; the mesh firmware
declares `ota` and accepts images when `JANUS_MAKER_DID` names a maker at
build time. **That firmware compiles** (2026-09-02, `JANUS_MAKER_DID` set,
Xtensa, 4 min 36 s in a cold target dir with the IDF installed): app image
**4 653 504 B**, 73.97 % of the 6 MiB factory partition, ELF 10 296 700 B,
and all six `esp_ota_*` entry points (`begin`, `write`, `end`,
`set_boot_partition`, `abort`, `mark_app_valid_cancel_rollback`) present in
the ELF. Nothing has run it.

### N3 — the bridge

`rusty_esp_iroh-bridge`: one iroh endpoint fronting N radio neighbours
over an in-memory bus on the host. A neighbour links with the signal
session (its key stays on it), sends `sig ‖ manifest` in sealed parts, the
bridge verifies under the neighbour's DID and lists it; telemetry is
re-framed onto `janus/media/1` as `nbrt` packets carrying the DID.

| Gate (host) | Result |
|---|---|
| A bus delivers addressed and broadcast frames, refuses over-MTU frames, drops on request | pass |
| Two neighbours (a C6 on ESP-NOW, a LoRa node) and an impostor with a forged manifest signature all link; two manifests verify, one is refused; 8 telemetry frames accepted; a replayed sealed frame and a forged frame are dropped | pass |
| `Request::Neighbours` lists exactly the two, each manifest verifying under the neighbour's own DID and parsing canonically, with the right reach tag and model, the impostor absent | pass |
| A subscriber to `nbrt` receives 8 packets, 0 lost, 4 attributed to each neighbour's DID and reach | pass |

Test totals after N3 + N5: 1 + 1 + 21 + 5 + 1 + 2 = **31** across the core, host and bridge suites.

## N6 — the size ledger per tier (2026-09-02)

The same node, four configurations, all `opt-level = "z"`, no LTO, one
codegen unit, 6 MiB factory partition:

| Tier | App image | Of 6 MiB | Notes |
|---|---|---|---|
| S3 LAN tier (`xiao-s3-sense-idf-mesh`, PSRAM, relay off) | 4 660 544 B | 74.08 % | the first build, 2026-09-02 |
| S3 relay tier (`--features relay`) | 4 766 784 B | 75.77 % | +106 240 B for n0's relays + pkarr |
| S3 with OTA declared (`JANUS_MAKER_DID` set) | 4 653 504 B | 73.97 % | the `esp_ota_*` sink adds nothing visible; layout drift |
| C6 LAN tier (`esp32-c6-idf-mesh`, RISC-V, no PSRAM, relay off) | **4 575 232 B** | 72.72 % | ELF 14 788 328 B; 4 min 31 s cold with the IDF and the RISC-V GCC installed on first build |

What a 4 MB part can hold is the practical answer this table gives: none
of these; 8 MB flash is the floor, as n0 found. Heap high-water and stack
use per tier are board rows in the umbrella's `hardware-verify.md`.

## N4 — the software half is complete (2026-09-02)

`Client::manifest` fetches a device's manifest and verifies the signature
under the DID the device claims (the DID carries the key), then parses it;
the sidecar JSON RPC gained `janusNeighbours`, a bridge's neighbours with
their manifests and signatures in hex for the home computer's existing
path. The bridge test exercises both: the bridge's own manifest verifies
through `Client::manifest`, and the two neighbours listed over the sidecar
verify under their own DIDs. iroh suites after this: **31** tests.

## Not yet measured

- **Anything on a chip**: the `xiao-s3-sense-idf-mesh` firmware builds
  (above) but no board has run it — boot, Wi-Fi, SNTP, the NVS key, N1's
  echo RTT and `EndpointId` stability across reflash all wait for hardware.
- The relay path (short ticket from another network): written behind the
  `-host` crate's `relay` feature (`relay.rs`: n0's std DNS resolver and the
  relay-certificate verifier), clippy-clean on the host; no relay has been
  dialled. The firmware now has a `relay` feature of its own that turns it on
  (`NodeConfig::relay = cfg!(feature = "relay")`), and **the relay-on
  firmware compiles** (2026-09-02, `cargo build --release --features relay`,
  Xtensa, 5 min 5 s in a cold target dir with the IDF already installed): app image **4 766 784 B**,
  75.77 % of the 6 MiB factory partition, against 4 660 544 B
  with relay off — so the relay tier costs 106 240 B of flash
  on top of the LAN tier. Nothing has run it.
- Two laptops for ten minutes (the one-machine run above is the substitute
  until there are two).
- **N5 on a board:** the relay-on and OTA-declaring mesh firmware flashed,
  a signed image pushed over Wi-Fi, the new `fw=` line on serial, and a
  deliberately unvalidated image rolling back on the second reset.
- **N3 on radios:** the `Radio` seam over a serial-attached C6 and an SX1262
  on a Pi; everything above it is the host test.

## The no-panic gate (host, 2026-09-02)

Every parser that takes bytes from a wire, a store or a bus must return an
error on bad input, never panic — the house rule made a test:
`tests/no_panic.rs` feeds each one random inputs from an LCG (the same corpus
on every machine) and mutations of a valid encoding (bit flips, overwrites,
truncation, extension, insertion, removal), under `catch_unwind` so a failure
names the parser and prints the input.

| covered | result |
|---|---|
| `Ticket::decode` / `parse_text`, `Binding::decode` + `verify`, `Assertion::decode`, `base32::decode` (20 000 rounds of random bytes and mutations of valid encodings), `media::PacketHeader::parse` and the postcard `rpc::decode_frame` for `Request` and `Response` (30 000), `sidecar::handle` on 12 000 random and mutated JSON requests | no finding |

## The webpki pin: why `cargo deny` stays red here (decision record, 2026-09-02)

`cargo deny check` reports four RUSTSEC advisories on `rustls-webpki 0.102.8`
(RUSTSEC-2026-0049 CRL distribution-point matching, RUSTSEC-2026-0098 URI
name constraints, a wildcard-name constraint, a reachable CRL-parse panic).
The fixes live in 0.103; nothing else in the graph wants 0.102, and the one
crate that does is n0's `rustls-rustcrypto` on branch
`feature-flag-algorithms-v0.0.2`, whose manifest pins `webpki = 0.102.0`.

The way out upstream exists and was checked: n0's later branch
`feature-flag-algorithms` (2026-03-05) drops `webpki` altogether — but it
moves the whole provider to the RustCrypto release-candidate generation
(`p256 0.14.0-rc`, `sha2 0.11.0-rc`, `ecdsa 0.17.0-rc`, `ed25519-dalek
3.0.0-pre`, `aes-gcm 0.11.0-rc`, `rsa 0.10.0-rc`), while every Janus crate
and `mid` sit on the stable `p256 0.13` / `sha2 0.10` line. Taking it would
put a second P-256 and a second SHA-2 into every firmware graph — the exact
thing the family's "one P-256, one SHA-2 per image" rule (and the S3's flash
budget) forbids — on pre-release crypto. RustCrypto's own `rustls-rustcrypto`
master is the same generation with no algorithm features at all.

So the pin stays, stated: the advisories are in certificate-revocation and
name-constraint corner cases of the relay's TLS path, where the peer is an
iroh relay we choose; the trade is not ours to make silently. It flips the
day n0 (or upstream) ships algorithm features on the stable crate
generation, or the family moves to 0.14 as a whole.

## iroh's first boot on silicon from a generated cell (C2, XIAO, 2026-09-11)

`espino make` generated the C2 project from a nine-line `make.toml` — `mesh`
beside `wifi-sta`, `camera-ov2640`, `mesh-media`, `access_point = true` — and
the image it built did not boot. Three defects, in the order the board found
them, none of which a host build can show. Method line: `board=xiao-esp32s3-sense
cell=C2 idf=5.5.1 toolchain=esp-1.97.0.0 profile=z/no-lto radio=softap-wpa2
self_metric=board-banner oracle=none-yet`.

| what stopped it | why | what fixed it |
|---|---|---|
| `rustc-LLVM ERROR: Cannot select: XtensaISD::PCREL_WRAPPER` | rustls' `NewSessionTicketExtensions::read` at `opt-level = "s"`, and again under fat LTO | the generator emits J3's profile for a mesh cell on an Xtensa chip: `z`, `lto = false`, rustls at `z` (`0b5095d`) |
| `E (1833) i2c: CONFLICT! driver_ng is not allowed to be used with this old driver`, then `abort()` at 1.8 s | that profile has no LTO, so esp-idf-hal's unused legacy-i2c calls reach the linker; it extracts the legacy object to satisfy them, garbage-collects the functions, and keeps the object's `__attribute__((constructor))`, which aborts when the new driver is linked — and the camera's SCCB is the new driver in IDF 5.5 | `CONFIG_I2C_SKIP_LEGACY_CONFLICT_CHECK=y`, emitted for exactly that profile (`c605685`). **`nm` on the ELF finds the constructor and not one legacy i2c function**: the check was protecting nothing |
| `mesh: runtime: Permission denied (os error 13)` | `EACCES` out of ESP-IDF's `eventfd()` (`components/vfs/vfs_eventfd.c:409`), which it returns when no eventfd VFS is registered — and tokio's I/O driver opens one for every runtime it builds | a `Board::prepare_async` seam the sketch answers with this package's `register_eventfd` (`bea02ad`, `7e2e334`) |

A fourth was found by the same fix and never reached the board: the facade's
mesh thread ran on ESP-IDF's 8 KiB default pthread stack. It asks for 114,688
bytes now — J3's number — and only on ESP-IDF, because that number overflowed
the thread on the laptop, where the node has always had the platform's 2 MiB.

What the board then printed, twice, from a cold boot:

| | |
|---|---|
| identity | `did:mata:29qcqKb5kMT529GSNgfcUU2gSf4bpd7EWUDEj2Mq7cb9J` — the same DID this board has carried since 2026-09-08, through every reflash |
| endpoint | `iroh::endpoint: endpoint; id=cb29bdc9a2` at 3.2 s, **the same id on the second boot**: the endpoint key persisted |
| ticket | 138 characters, printed at 3.3 s |
| media | `mesh: 0 subscribers, 300 frames, 0 blocks` at 26.8 s and 600 at 51.8 s — **12.000 frames/s** into the mesh against the cell's `fps = 12` cap, with nobody subscribed |
| image | 4,655,104 bytes of app, 73.9 % of the 6 MiB factory partition |

### The adoption ticket is not stable across boots, and that is correct

The two boots printed two different tickets — 123 of 138 characters shared,
the tail different — while the endpoint id was identical. The ticket carries
the address the node answers on as well as its key, and iroh binds a fresh UDP
port each boot. So **the endpoint id is the "key persisted" test; the ticket is
not**, and a ticket is only good for the boot that printed it. The runner
asserted the wrong one and dialled with a ticket two resets old; it now
compares endpoint ids and reads the ticket off the live capture.

Nothing has received this media yet. The board's 12 frames/s is its own
counter, and the row that turns it into a measurement is the trip: a laptop on
the board's access point, dialling the ticket, counting what arrives.

### C2's trip: a subscriber on the board's own network (2026-09-11)

The laptop joined the network the board hosts, dialled the ticket that boot
printed, and subscribed for 60 s. Method line: `board=xiao-esp32s3-sense
cell=C2 radio=softap-wpa2 client=killer-be200-802.11n link=802.11n-ch1
oracle=iroh-client-sequence-accounting self_metric=board-mesh-counter`.

| | laptop | board |
|---|---|---|
| media | **721 packets received, 0 lost, 0 reordered**, 3,042,730 bytes, **12.017/s** | `mesh: 1 subscribers` — the counter went 300 → 600 → 900 frames pushed across the trip |
| frame rate | receiver 11.9 fps by its own wall clock; **12.01 fps from the board's timestamps** | 12.000 fps measured at boot (300 frames per 25.000 s), cell cap 12 |
| frames | largest 10,428 B, mean 4,220 B | — |
| throughput | 0.406 Mbit/s | — |
| connect and echo | **10/10 answered**, min 549.56 / median 556.218 / max 563.082 ms | — |

**Both ends agree to one frame.** The board pushes at 12.000 frames/s, so 60 s
is 720 frames; the laptop counted 721 packets, and the extra one is the frame
already sitting in the slot when the subscription opened. Nothing was lost and
nothing arrived out of order, over Wi-Fi, with the board acting as the access
point and the media going out as QUIC streams because a 4 KB frame does not
fit a datagram.

**What the echo number is not.** All ten calls are cold: the host client opens
a fresh connection per call and the runner spends a fresh process per call, so
each figure is a full QUIC and TLS handshake with a 240 MHz chip doing the
crypto, plus one round trip. It is what a caller waits for when it arrives
cold, and it is not an RTT. A warm number needs a client that holds the
connection open, which the host API does not expose today. Recorded as a gap.

**C2 is Verified.** The one thing the row does not carry is "into a home
computer": the subscriber was `rusty_esp_iroh-host`'s own client on a laptop,
because mata-master waits on the iroh 0.97-versus-1.1 skew. The device half is
the whole of what a board can prove alone, and this is it.

### What stands between C2 and a home computer (read 2026-09-11, both repos)

C2's note used to say the home-computer half "waits on the iroh
0.97-versus-1.1 skew". That named a cause nobody had checked. Read on
mata-master's `janus-fleet-proposal` branch and here, the picture is four
things, and the version gap is neither the first nor the one that is proven:

1. **The device does not advertise itself.** A generated mesh cell compiles no
   mDNS in (the project adds only `espressif/esp32-camera`) and the facade
   never calls `advertise_sidecar`, which J3's hand-written firmware does. So
   nothing can discover C2; it is reachable by ticket alone. **Ours, and
   nothing blocks it.**
2. **Discovery does not need iroh at all.** The home computer's pair client
   browses mDNS through `mdns-sd`, and `packages/janus-fleet` has no iroh
   dependency — it reads TXT strings (`iroh_node_id`, `iroh_direct`,
   `iroh_alpns`). So step 1 alone is enough to get a Janus device **listed**.
   The version question only reaches the *dial*.
3. **Whether iroh 0.97 can dial iroh 1.1 on a LAN is untested.** Janus pins
   `iroh = "1.1"`; mata-master's lockfile resolves `iroh 0.97.0` in eight
   packages. Nobody has tried it — not here, not there. It is an assumption
   gating a whole workstream and it is an afternoon's experiment: a throwaway
   0.97 client dialling this board.
4. **The home-computer side's own blockers are not versions.** Its proposal
   names three: no `ProofKind` backs a media claim, `MediaController::spin_up`
   returns `Unavailable` until `rusty_esp_iroh-host` is wired in, and the
   adoption loop cannot live where it is needed because the pair client
   depends on the daemon crate.

If the dial does turn out to be incompatible, the fix there is an upgrade, not
a second endpoint: mata-master's iroh surface is centralised in
`mata-sync/src/network.rs` (~128 lines) with eight cross-crate public
signatures, and its own upgrade plan already schedules `iroh 0.97→1.1 last`.
Running two endpoints in one process is the thing that repo has already been
bitten by and wrote down — a first-call-wins global node, one advertised
`iroh_node_id`, and one secret-key file.

### The device publishes itself (2026-09-11, N4's first half on the board)

A generated mesh cell advertised nothing and was reachable only by a ticket
someone already held. It now publishes the OEM sidecar's own service, so a
home computer needs no change to list it. On the XIAO, third line after the
endpoint:

```
I (3245) esp_idf_svc::mdns: Initializing MDNS
I (3254) rusty_esp_iroh_esp::idf: mdns: mesh-cam.local _mata-oem-sidecar._tcp port 60520 with 14 TXT keys
```

The hostname is the model's last segment as a DNS label, the port is the iroh
UDP port (the one the ticket also carries, and it is new every boot), and the
TXT record is `Node::sidecar_txt`. Cost: the app grew 4,655,136 → **4,691,632
bytes**, +36,496 for the IDF mDNS component, 74.5 % of the 6 MiB factory.

Three pieces, because the facade cannot call ESP-IDF and the sketch has no
`Node`: `advertise_parts` here takes the record and the port instead of a
`Node` (`advertise_sidecar` is now the Node convenience over it); the facade
sends the TXT record back from the mesh thread the way it already sends the
DID, the ticket and the port, and advertises on the caller's thread so one
thread still owns the board; the generator compiles `espressif/mdns` in and
emits the board's answer.

**What this is not.** The board saying it published is a self-metric. The row
N4 wants is a client hearing it, and the runner now browses for the service
from the laptop — one hand-built PTR question, the answer read off the wire,
because Windows PowerShell has no mDNS browser. The instrument was proven
both ways on the home network first: **12 datagrams from four responders** to
the meta-query every responder answers, and **0** for
`_mata-oem-sidecar._tcp.local`, which is the negative control. The trip is
what turns this into a row.

### The iroh version skew does not block the dial (measured 2026-09-11)

"Blocked on the iroh 0.97-versus-1.1 skew" had been written into plans as
though it were a finding. It was an assumption, and nobody in either
repository had tested it. Method line: `client=iroh-0.97.0
server=rusty_esp_iroh-host-on-iroh-1.1 link=loopback relay=none
preset=N0DisableRelay resolution=mata-master-Cargo.lock`.

| what a 0.97 client asked a 1.1 Janus node | what came back |
|---|---|
| `janus/echo/1` | connected **3.3 ms**, round trip **4.1 ms**, reply byte-identical — **and the node's own counter went `echo=0` → `echo=1`** |
| `mata-oem-sidecar/rpc/1` `{"op":"ping"}` | `{"ok":true,"body":{"ping":"mata-oem-sidecar-ok"}}`, the contract's own reply, in 3.3 ms |
| `mata-oem-sidecar/rpc/1` `{"op":"janusManifest"}` | `{"ok":true,"body":{"did":"did:mata:bihZ…","domain":"janus-manifest-v1","manifest_hex":"…"}}` in 2.3 ms |
| a greeting instead of JSON | `{"ok":false,"error":"malformed RpcRequest…"}` — the application rejecting a payload, which is the transport working |

So a home computer on iroh 0.97 can reach a Janus device on 1.1, negotiate
both ALPNs, and speak the sidecar contract including the signed manifest.

**What it does not say.** Loopback, with the address taken from a ticket: no
Wi-Fi link, no relay, no discovery, and not the chip. Dialling the board over
its own access point is an offline trip and has not been run. Two cargo traps
are recorded with the probe, which is vendored at
`rusty_esp_iroh/tools/iroh097-probe` so the result stays checkable: iroh 0.97
needs mata-master's own lockfile to resolve (a fresh resolve picks release
candidates around `ed25519-dalek 3.0.0-pre.1` that no longer compile), and
`Endpoint::builder` takes a preset. The crate declares its own `[workspace]`,
so it never puts a second iroh major in this repo's graph.

### The advertisement cost the media path its memory (2026-09-11)

C2's trip after the device gained mDNS: the laptop **listed** the device —
`192.168.71.1` answered a PTR question for `_mata-oem-sidecar._tcp.local` with
`kind=oem_sidecar` and the model in it, which is N4's first half measured from
the client rather than asserted from the board's log — and then received **0
media packets** where the same cell had delivered 721 an hour earlier.

The client returned after **36 s** of a 60 s subscription. That is a handshake
plus a 30 s QUIC idle timeout, which is what a connection carrying no traffic
does, so the board sent nothing. The board could not say so: its periodic line
counted frames the *sketch* pushed and never packets the *node* sent. It does
now, with the free heap beside them, and the first boot with that line said:

| | free internal heap |
|---|---|
| the tier the generator had been emitting | **21,815 B** |
| J3's mesh tier (`SPIRAM_MALLOC_ALWAYSINTERNAL=0`, stacks allowed external, static Wi-Fi TX buffers) | **59,263 B** |

Same board, same cell, one variable: **+37,448 bytes, 2.7×**. A tokio blocking
thread — which is how the node runs a media source that blocks — takes 8 KB of
internal stack before any QUIC send buffer, and 21.8 KB is not room for that
plus a camera plus a SoftAP.

**What is proven and what is not.** Proven: media worked before the
advertisement, free internal heap was 21,815 B after it, and the tier change
raises that to 59,263 B. **Not proven: that the shortage is what stopped the
media.** No subscriber has run against the new tier — that is a trip, and
until it runs this is a plausible cause with a measured mechanism, not a
diagnosis. If media returns, the row is the pair of heap numbers above; if it
does not, the `sent` and `send-errors` counters now say which way to look.

### The tier that crashed, and the one that did not (2026-09-11)

Taking J3's memory tier wholesale — four settings at once — crashed the board
under load: `Guru Meditation Error: Core 1 panic'ed (LoadProhibited)`,
`EXCVADDR 0x00000000`, a ROM copy from a **null source** into a PSRAM
destination, in the send path mid-echo. The trip read `echo 8/10` and no media
summary at all, both downstream of the reboot. Changing four things at once is
what made it unattributable, so two came out:

| setting | kept? | why |
|---|---|---|
| `SPIRAM_MALLOC_ALWAYSINTERNAL=0` | **kept** | the whole of the benefit, and it falls back to internal whenever a caller asks for DMA or internal caps |
| `SPIRAM_ALLOW_STACK_EXTERNAL_MEMORY=y` | **out** | task stacks in PSRAM cannot be used while the cache is disabled; J3 had no camera and no DMA-heavy ISRs beside it |
| `ESP_WIFI_STATIC_TX_BUFFER_NUM=8` | **out** | it replaced 64 dynamic TX buffers on a cell that streams a camera, and the fault was in the send path |
| `MDNS_MAX_SERVICES` 10 → 4 | kept | a Janus device publishes one |

And one defect the crash log exposed on the way: **iroh logs every packet it
sends at INFO**, and ESP-IDF's logger writes to the UART synchronously. 191 of
418 serial lines on that trip were `poll_send`, one per packet, while the
media path was trying to run. A mesh cell now quiets the transport targets
through `esp_log_level_set` — the sketch's own lines stay, because the runner
reads the banner and the counters off them.

Free internal heap, same board, same cell, at the 300-frame mark:

| | free internal |
|---|---|
| the tier the generator had been emitting | 21,815 B |
| J3's full tier (crashed under load) | 59,263 B |
| the allocator preference alone, plus a quiet transport | **73,119 B** |

**3.35× the starting point without either dangerous setting** — and the second
row says the two that came out were contributing nothing anyway. Whether this
is what the media path needed is still the next trip's question: idle proves
nothing, because the crash only happened under load.

### Quieting a library silenced a row (2026-09-11)

Silencing iroh's chatty log targets took `iroh::endpoint` with them, and that
target prints the endpoint id once at startup — which is the line an offline
run reads to prove the endpoint key survived a reflash. The next trip stopped
at pre-flight with `endpoint-stable FAIL … ()`: an empty id, not a changed
one. A trip spent on a one-word mistake.

`iroh::endpoint` is now excluded from the quieting by name, with the reason
beside it. The runner also says which way the check failed — no line at all,
versus an id that genuinely changed — because those are different findings and
the message read as though the key had not persisted.

Verified on the board after the fix: **one** `endpoint; id=` line, **zero**
`poll_send` lines, free internal heap 73,131 B. The row and the quieting hold
together.

**The standing lesson.** Anything a runner parses off the serial is part of
the device's contract, not incidental output, and a log level is a load-bearing
decision. The generated sketch's own banner lines are safe; a dependency's are
borrowed, and this one should eventually be the sketch's to print.

### N4's first half, and the media row with both ends (2026-09-11, 22:13)

The trip that closes the evening. Method line: `board=xiao-esp32s3-sense
sketch=janus/mesh-cam outputs=mesh-media radio=softap-wpa2 ssid=janus-cam
listen_secs=60` — written after the board named itself, from what the banner
and the passes found.

| | laptop | board |
|---|---|---|
| **listed** | `192.168.71.1` answered a PTR question for `_mata-oem-sidecar._tcp.local`, `kind=oem_sidecar`, and the model in the record | `mdns: mesh-cam.local … 14 TXT keys` |
| connect and echo | **10/10**, min 507.0 / median 520.1 / max 524.5 ms, each a cold QUIC handshake | — |
| media, 60 s | **720 packets, 0 lost, 0 reordered**, 3,163,559 B, largest 10,578 B, source 12.01 fps from the board's timestamps | `1 subscribers (1 at the node)`, **0 send-errors** |
| media, as rates | **12.000 /s** | **12.040 /s** over 25 s of its own uptime — **0.33 % apart** |

**Rates, not totals.** The board prints every 300 frames, so its last line
lands before the subscription ends; comparing the totals read "-232
unaccounted" on a trip where nothing was lost. The serial line already carries
the board's uptime in its `I (nnnnn)` prefix, so the runner computes the rate
from that and says plainly that the totals cover different windows.

**The mechanism, quantified.** Free internal heap across this run: **72,915 B
at rest, 55,915 B at its lowest** — the media path costs **17,000 bytes of
internal RAM**. The tier that killed it left **21,815 B** free. 17,000 of
21,815 is what a media subscription would have had to fit into, with
fragmentation, beside a camera and a SoftAP; it did not, the node accepted the
subscription and sent nothing, and the subscriber's connection idled out. That
is no longer a plausible cause with a measured mechanism — it is the diagnosis,
and the arithmetic is here.

The quieter transport shows in the echo too: the median fell from 556.2 ms to
**520.1 ms**, and the whole trip's serial capture is 171 lines with **zero**
`poll_send` in it, against 418 lines of which 191 were `poll_send` before.

**C2's device half is complete and N4's first half is measured.** What remains
of "into a home computer" is adoption: the node answers `Request::Adopt`, but
the host client exposes no method for it and the example has no such op, so no
laptop has adopted a device on silicon yet.

### Media reproduced, adoption missed the trip (2026-09-12)

The trip with `-Adopt`: **mdns-listed passed for the third time**, echo 10/10
at a 521 ms median, and **media 721 packets in 60 s, 0 lost, 0 reordered,
12.017/s** — the same numbers as the night before, from a cold boot, which is
the reproduction that makes the C2 row a measurement rather than an event.

Adoption did not run. The client answered `unknown op adopt`: the runner uses
a copy at `C:/janus-i`, and the adopt op had been built into the repository's
own target directory. A day-old binary, and the laptop was already dark when
it said so.

Three things came out of that, in the order they bit:

1. **The client can say what it can do.** `ops` lists its verbs and answers
   before the ticket is parsed, because asking a program what it can do must
   not require a device to ask it about.
2. **The pre-flight checks capability, not existence.** It asks the client for
   its ops and refuses by name when one the run needs is missing — `adopt`
   only when `-Adopt` was passed. Both arms were run: a stale client is
   refused by name, the current one passes naming what it needs.
3. **Two old traps, both re-learned.** The probe had to go through `cmd /c`
   like every ffmpeg call here, because PowerShell 5.1 turns a native
   command's stderr into ErrorRecords whether you merge it with `2>&1` or send
   it to a file with `2>`, and under `Stop` that throws — on exactly the case
   worth catching, killing the run with an empty message. And the missing-op
   test compared with a word-boundary regex whose backslash arrived as a
   **literal backspace** through two layers of quoting, so it matched nothing
   and called a good client useless. It compares against the list now.

**Adoption itself is proven, on this laptop.** Against a local node: adopted at
roster_version 3, a stranger presenting the same record refused, an older
roster version refused, the owner may read telemetry, and the device then
reports itself `paired` in its own sidecar status. What is missing is the same
thing on silicon, which is one trip.

### The heap after twelve minutes (2026-09-12)

The soak the row asks for is an hour; what ran was twelve minutes, because the
monitor returns cleanly at about 720 s whatever `--timeout` says. There is no
clamp in the CLI's own parsing, so the cause is further in and is not yet
found. **A monitor that silently ignores the duration it was given is worth
fixing before a longer soak depends on it.**

What the twelve minutes say, 28 samples, 12.000 fps sustained, no warnings:

| board uptime | free internal |
|---|---|
| 27 s | 73,207 B |
| 4 min | 72,767 B |
| 11.7 min | 72,767 B |

It fell 440 bytes over four minutes and then went **bit-identical for the last
five samples** — 100 seconds with no change. The whole-run slope is −1,876
B/hour and the second-half slope −362 B/hour, and both are the tail of that
settling rather than a leak. Not the row as written, and recorded as what it
is: twelve minutes, flat at the end.

### N4: a device adopted on silicon (2026-09-12, 08:47)

The row reads "the pair client lists the device over mDNS and adopts it". Both
halves are now measured, on the XIAO, over a network the board hosts itself.
Method line: `board=xiao-esp32s3-sense cell=C2 radio=softap-wpa2
owner=deterministic-bench-key oracle=device-sidecar-status
self_metric=client-verdict`.

| what adoption has to survive | result |
|---|---|
| the owner adopts | **accepted**, roster_version 3 |
| **a stranger presenting the owner's own record** | **refused** — the record is public once sent, and only the key named inside it may use it |
| **an older roster version** | **refused** — this is what revocation by rotation means |
| the owner reads telemetry afterwards | **yes** |
| the device's own account of itself | `pair_state=paired` in its sidecar status |

Device `did:mata:29qcqKb5kMT529GSNgfcUU2gSf4bpd7EWUDEj2Mq7cb9J`, the identity
this board has carried since 2026-09-08, now owned by
`did:mata:212HLw3kvFRjaKN8edYhbcj5JKF53ZbcJ6J9yLg6Sh17N` — **a deterministic
bench key, not a person.** The command says so in its own output, and the
device keeps it.

Media reproduced a third time in the same trip from a cold boot: **721
packets, 0 lost, 0 reordered, 12.017/s**; the service listing passed a fourth
time. Neither was disturbed by adoption, which runs last for that reason.

### And a defect adoption exposed: the advertisement does not follow the pin

`the record it advertises after adoption says paired: **False**`. The device
reports `paired` when asked directly and keeps advertising `pair_state=open`,
because the mDNS record is published once at boot and never revisited. A home
computer browsing for devices would list an owned device as free to claim,
which is the one thing that record exists to say.

Not yet fixed, deliberately: the fix touches the mDNS handle the board holds,
and rushing it after a green trip is how the last three defects were made.
Written down with the numbers instead.

### The board's send rate needs an interval that is fully inside the subscription

The same trip read `board 10.853/s vs laptop 12.017/s -- 10.73 % apart` and it
was the comparison that was wrong, not the board. The rate was taken from the
first board line with `sent > 0` to the last, and both straddle an edge: the
subscription starts inside the first interval and ends inside the last, so
each counts wall time the board was not sending. The four lines say it plainly:

| board uptime | sent | interval rate |
|---|---|---|
| 26.8 s | 0 | — |
| 51.8 s | 179 | begins before the subscription |
| 76.8 s | 479 | **12.000 /s — fully inside** |
| 101.8 s | 722 | ends after the subscription stopped |

**12.000/s against the laptop's 12.017/s is 0.14 % apart.** The runner now uses
only intervals fully inside the subscription, and says there is no clean window
rather than quoting one that includes dead time.

Free internal heap: 72,915 B at rest, **53,827 B at its lowest** — this trip
put the media path's cost at **19,088 bytes**, against 17,000 measured the
night before, the difference being adoption's own work. Both are far above the
21,815 B that the old memory tier left free, which is why media died there.

## The toolchain moved: Xtensa Rust 1.98.1.0 takes fat LTO (2026-09-16)

The question the plan had carried since 2026-09-11 — does the next toolchain
fix the LLVM crash in rustls (`Cannot select: XtensaISD::PCREL_WRAPPER`) —
was asked of 1.98.1.0 (released 2026-09-08), installed side by side as
`esp-198` with `espup install --name esp-198 --toolchain-version 1.98.1.0
--targets esp32s3`; the `esp` toolchain stayed 1.97.0.0. The generated C2
project was copied beside itself with its `Cargo.lock`, so only the toolchain
and the profile changed, one variable per build:

| toolchain / profile | `.flash.text` | `.flash.rodata` | flash total (+iram +data) | Δ vs shipping |
|---|---:|---:|---:|---:|
| 1.97.0.0 / `z` / no LTO (what ships) | 3,690,172 | 873,904 | 4,693,507 | — |
| 1.98.1.0 / `s` / fat LTO — the crashing profile | 3,574,068 | 728,212 | 4,431,451 | −5.6 % |
| **1.98.1.0 / `z` / fat LTO** | 3,143,000 | 742,500 | **4,014,687** | **−14.5 %** |
| + `panic = "immediate-abort"` | 3,025,972 | 630,020 | 3,785,163 | −19.4 % |
| + `tracing` capped at info | 3,025,676 | 630,020 | 3,784,867 | −19.4 % |

Method: `xtensa-esp32s3-elf-size -A` on the linked ELF; totals are text +
rodata + `.iram0.text` + `.dram0.data`, the four sections the app image
carries. No `Cannot select` in any 1.98.1.0 build; the `s` + LTO build
linked in 3 m 10 s from a cold target directory. Sizes are deterministic and
needed no board; whether the LTO image *runs* is a separate row and waits on
a boot.

What was and was not taken:

- **`z` + fat LTO is the generator's profile for a mesh cell on Xtensa from
  1.98.1.0 on** (`espino make image --toolchain esp-198`; the version is read
  off `rustc +name --version`, and an unnamed toolchain keeps the profile
  that builds everywhere). 1.98.0.0 was never tried, so it is not claimed.
- **`panic = "immediate-abort"` is not taken.** 229,524 B, but it erases
  every panic message, and the runbook reads panics through the ELF. It is
  the lever to pull when a fit demands it, behind
  `cargo-features = ["panic-immediate-abort"]`.
- **The tracing cap is not a lever here**: 296 B.

### Why the size matters: two app slots

The XIAO has 8 MB. After `nvs`, `phy_init`, `otadata`, a 116 KB filesystem
and `identity` (kept last, so a reflash never touches the key), two
64 KB-aligned app slots of **0x3e0000 = 4,063,232 B** each are what is left.
The shipping image (4,693,507 B) fits neither; the LTO image (4,014,687 B)
fits with 48,545 B to spare, before the OTA seams themselves are linked. That
margin is thin and the composer checks it at every build (exit 3: does not
fit), which is where `immediate-abort` waits.

## Signed updates reach the facade (host, 2026-09-16)

N5 built the whole mechanism — the manifest, the sink, the session, the
owner-only RPC, the two-slot host model, `EspOtaSink` over `esp_ota_*` — and
`rusty_esp_arduino` bound every node with `ota: None`, so an image was
`Unsupported` however well it was signed. Two seams on `Board` close that:
`ota_sink()` hands over the inactive slot (only asked for when the device has
a maker to trust) and `ota_running_valid()` cancels the bootloader's pending
rollback (called once the endpoint is up, so an image that boots but never
reaches the mesh is the one the bootloader drops). The manifest promises
`ota` only when both exist, and `mesh::last_ota()` is the sketch's cue to
restart.

| the facade's test, on the laptop board's two 1 MiB slots | result |
|---|---|
| a maker named at `identity::begin`, a slot from the board → `ota_running_valid` called exactly once, after the endpoint came up | pass |
| the owner adopts, then pushes a maker-signed 40,000-byte image through the same client | `Committed { firmware: "1.5.0" }` |
| the sketch reads the same string back through `mesh::last_ota()` on its next `service` | pass |

The generated sketch's board answers `ota_sink` with `None` on a single-app
table (`esp_ota_get_next_update_partition` is null there), so a device
without a second slot never promises what it cannot take.

## Abuse over loopback: garbage on every ALPN, and a flood (host, 2026-09-16)

The parsers have had their no-panic gate since 2026-09-02; this is the
node's stream handlers under the same abuse over real QUIC, as two client
ops the console, the CLI and a test all share. `Client::garbage` opens
`rounds` streams per ALPN cycling eight shapes — empty; one byte; a length
prefix nothing could satisfy (`0xFFFF_FFFF`); one over the frame cap; one
byte short of its own prefix; 1,500 random bytes; 64 KB + 64 random bytes; a
well-formed prefix with a garbage body — then three garbage datagrams on a
media connection, from a fixed-sequence generator so a failure replays.
`Client::flood` opens `level` media subscriptions at once, each on its own
connection. Neither report is a verdict: the ping afterwards is.

| over loopback | result |
|---|---|
| 40 garbage streams on 5 ALPNs (`echo`, `rpc`, `media`, `sidecar rpc`, `ota`) and 3 garbage datagrams, then `Ping` | `Pong` |
| 4 subscriptions at once, 300 ms each | 4 served, 0 failed, then `Pong`; the node counted ≥ 4 subscribers |

What this does not say: where the *board* stops. The node has no cap on
subscribers today; a media subscription costs 17,000–19,088 B of internal
RAM on the XIAO (measured 2026-09-11/12) against ~73,000 free, so a handful
will exhaust it. The runner's `-Flood` pass ramps 1, 2, 4, 8, 16 with a ping
between levels and, if the board restarts, waits for its banner and asks
again — the row is the level it served and whether it came back by itself.
A cap is designed from that number, not before it.

## A cap on live subscribers, and an update that says what it is doing (2026-09-16, from Run 4's second attempt)

**Four media subscriptions at once panicked the XIAO ESP32-S3** —
`thread 'tokio-rt-worker' panicked at …/sys/sync/condvar/pthread.rs:39`, a
condvar that could not be created, then `rst:0xc (RTC_SW_CPU_RST)` — two
were served and three were never asked. The media handler gives every
subscriber a thread for its source and a channel; on the XIAO the fourth of
those is the allocation that fails. So the node refuses a subscriber beyond
`NodeConfig::max_media_subscribers` **before** anything is allocated for it,
closes its connection with `busy`, and counts it (`media_refused`), beside a
live count (`media_live`) that a guard brings down however the handler ends.
`0` is no cap, the host's default; the facade sets two on ESP-IDF and the
generated sketch states the number and its reason.

| over loopback, a node capped at two | result |
|---|---|
| four subscriptions at once | 2 served, 2 refused, `media_refused` = 2, then `Pong` |
| after they end | `media_live` = 0, and one more is served |

**The signed update timed out at the client with nothing on the device's
log.** The client wrote 4,028,080 bytes — a QUIC write completes when the
bytes are accepted, not received — then allowed 10 s for the verdict while
the device was still writing flash. `Client::ota` now waits 30 s plus a
second per 50 KB for the verdict (110 s for that image), and every timeout
or stream error names its stage and how many bytes had been sent. The
device logs the admission (`ota: admitted <firmware> (<len> bytes)`), every
512 KB written, the stop with its reason, and the verdict. Whether the
timeout was the whole story is what the next attempt's log will say.

## N5 on silicon: a maker-signed update over the board's own Wi-Fi, into the other slot, kept after a hard reset (2026-09-16, 22:23)

The XIAO ESP32-S3 Sense, running the two-slot C2 from `ota_0` (0x20000),
adopted by the bench owner. The owner pushed `ota_sign`'s manifest and the
4,031,312-byte image through the client's `ota` op over the board's access
point. Both ends recorded it:

| where | what |
|---|---|
| device, 19.49 s uptime | `ota: admitted 0.1.1 (4031312 bytes) from the owner; writing` |
| device, 30.57 s → 84.02 s | `ota: 524845 … 3670328 of 4031312 bytes written`, a mark every ~9 s: **58.8 KB/s into flash** (3,145,483 B over 53.45 s between the first and last marks) |
| device, 90.16 s | `ota: all bytes in; verifying and committing` |
| device, 91.26 s | `ota: committed 0.1.1` — **1.1 s** to hash-check and set the boot partition |
| device, 91.29 s | the sketch: `update 0.1.1 is in the other slot; restarting into it`, then `rst:0xc (RTC_SW_CPU_RST)` |
| client | `Committed { firmware: "0.1.1", sha256: b2daca3e… }` in **72.79 s** |
| the next boot | `Loaded app from partition at offset 0x400000`; the same endpoint id `cb29bdc9a2…` (`identity` untouched); mDNS up at 2.98 s |
| a hard reset after that | `Loaded app from partition at offset 0x400000` again: the running image had marked itself good, the bootloader did not roll back |

Method: the runner's `-OtaImage`/`-OtaManifest` pass, rows `ota-committed`,
`ota-restart`, `ota-other-slot` (0x20000 → 0x400000, both read off the
bootloader's line), `endpoint-after-ota`, `ota-valid-after-reset`; the
device's lines from its serial capture. What stays host-tested only: a
non-validating image rolling back, and a bad signature never getting
`OtaReady` (the N5 host rows above). The second attempt's timeout is
explained by the numbers: 72.8 s end to end against a client that once
allowed 10 s for the verdict.

Also that run: the cap held. With `max_media_subscribers = 2`, levels 1
and 2 were served, the board answered a ping after each, and it did not
restart (the run before, uncapped, panicked at four). Level 3 was not
asked — the flood example doubled 1, 2, 4 — and asks now.

## The family is on crates.io (2026-09-16, evening): what unblocked the last fifteen

Eleven crates had been live since the morning; fifteen were blocked by three
dependencies crates.io could not resolve. Each was cleared in the least
invasive way that leaves a consumer with the same bytes we build:

| blocker | what was done |
|---|---|
| `mid-types` and `mid-signer` existed only on the `mid` repository's `device-signer-leaf` branch | published as `mid-types 0.2.0` and `mid-signer 0.2.0` from that branch (their own dependencies were already on crates.io); `rusty_esp_mid` depends on the registry versions, with a `[patch]` to the branch so a test build has one `DeviceSigner` — the other mid crates it uses are dev-dependencies only, which publish strips |
| `rusty_flac` needed its `no_std` branch with the `libm` feature | rusty_flac #8 merged, #7 released 0.1.3, published (the repository has no registry token, so by hand); `rusty_esp_audio-core` depends on `0.1.3` |
| `rusty_esp_iroh-host` needed n0's feature-gated branch of `rustls-rustcrypto` so the chip can carry P-256 alone; the crates.io 0.0.2-alpha has no such feature | the branch republished unchanged as `rustls-rustcrypto-gated 0.0.2-alpha` (its provenance in its description; not a remake, not maintained here); `rusty_esp_iroh-host` depends on it by version through a `package` rename, so no source changed |

Order and timing: new crates are limited to a burst and then about one per
ten minutes; a patient publisher ran detached, sleeping until the time
crates.io named on each 429, in dependency order:
mid-types 0.2.0 and mid-signer 0.2.0 (22:44), rusty_flac 0.1.3 (22:47), rustls-rustcrypto-gated 0.0.2-alpha (23:28); then rusty_esp_mid-core (22:50), rusty_esp_mid-esp (22:55), rusty_esp_signal-core (22:59), rusty_esp_signal-esp (23:03), rusty_esp_audio-core (23:06), rusty_esp_iroh-core (23:09), rusty_esp_audio-esp (23:19), rusty_esp_audio (23:39), rusty_esp_iroh-host (23:49), rusty_esp_mid (23:59), rusty_esp_signal (00:09), rusty_esp_iroh-bridge (00:19), rusty_esp_iroh-esp (00:29), rusty_esp_iroh (00:39), rusty_esp_arduino (00:49) — 2026-09-16 into 09-17.

Verified live by `cargo search` on each of the twenty-six: 26 of 26 at 0.1.0, 2026-09-17 00:51, none missing.
What is not on crates.io, by decision: the composer (`espino`), and the
umbrella.

---

## 2026-09-21 — the mesh firmwares kept the device key in the owner's partition

Both hand-written mesh firmwares opened the **default `nvs`** partition for
the device key:

```rust
let mut kv = EspNvsKv::open(nvs_partition, "janus")?;
```

`nvs` is the partition `espino provision` rewrites. So an owner changing
their Wi-Fi would have re-minted the device's DID and taken its owner pin
with it — the device would have become a different device, and its adoption
would have been gone. That is not hypothetical: an ESP32-CAM did exactly
that until the key was moved out, which is why the `identity` partition
exists (espino ledger, 2026-09-05).

The espino-**generated** projects have always opened `IDENTITY_PARTITION`.
These two predate that decision and never caught up.

### The cause was the table, not the call

Neither `partitions.csv` had an `identity` partition at all. Their comments
said so plainly — *"NVS (the device key lives there)"* — so the firmware was
doing exactly what its table allowed. Both tables now end the flash with it,
matching espino's convention byte for byte:

```
identity, data, nvs, 0x7fd000, 0x3000     # 0x7fd000 + 0x3000 = 0x800000
```

The call is `open_custom(IDENTITY_PARTITION, "janus")` — `open_custom`, not
the generated code's `_unchecked`, so it keeps the protection check `open`
had: a plaintext partition is still refused unless built with
`allow-insecure-dev`.

### ★★ Neither firmware compiled, which is how they drifted

Trying to verify the fix found they were already broken, independently of
it:

```
error: environment variable `JANUS_WIFI_SSID` not defined at compile time
error[E0063]: missing fields `boot` and `max_media_subscribers` in
              initializer of `NodeConfig`
```

`NodeConfig` had gained two fields and these initializers had not. **Nothing
builds these firmwares**, so nothing told anyone — and that is the same
reason the identity decision never reached them. A compile error is only a
signal if something compiles.

Filling the fields used the library's own measurement rather than a
convenient zero: the S3 cap is **2**, because it "served two and panicked at
four, a subscription costing 17,000–19,088 B of its ~73,000 B of free
internal RAM (2026-09-16)". The C6 is left at the default 0 and says so —
that figure is the S3's and this part has different free RAM.

### Verified

| | |
|---|---|
| `xiao-s3-sense-idf-mesh` | builds, 4m 01s, ELF 10,332,504 B |
| `esp32-c6-idf-mesh` | builds, 2m 53s |
| both `partitions.csv` | parse under `espflash partition-table` |

Their lockfiles moved in the process — the family resolved 0.1.0 → 0.1.1 and
`rusty_esp_signal-core` to 0.2.0 — because these depend on the siblings by
git URL on a default branch. The stale lock is part of why they stopped
building.

**Not verified: any of this on a board.** The fix changes where the key
lives, so a board flashed with the new table mints a NEW DID; the old one is
in a partition nothing reads any more. That is correct and it is a one-way
step for any device already carrying an identity.

## Fewer instructions per request and per packet (2026-12-30)

Counts, not times: the same bench source built for riscv32imac (the C6's
ISA) over this tree and over the tree before it, retired instructions counted
inside the measured region, every output hashed into an anchor that did not
move. Fixtures are made outside the region. The profile is the mesh
firmwares' own: `opt-level = "z"`, `lto = false`. An earlier version of this
entry quoted fat LTO, which they do not use, and a byte-wise `memcpy`, which
ESP-IDF does not use; the media rows below copy by words.

### Wins, each its own commit

| vein | change | instrument | before | after |
|---|---|---|---:|---:|
| a key set up again on every use | owner pin compared as bytes, not decompressed | Manifest, Time, Ticket, Ping to a pinned node | 1,763,807 | 18,036 |
| | | 3 signed Telemetry, 1 update offer | 113,032,471 | 111,287,038 |
| | QUIC header key kept expanded | 48 full packets out, 24 in | 24,515,777 | 23,868,641 |
| | | 64 small packets in, a third damaged | 4,228,262 | 3,653,030 |
| the RPC frame walked byte by byte | byte fields cross postcard as one string | a bridge lists 3 neighbours | 32,535 | 8,216 |
| the sidecar's JSON built to be thrown away | hex from a table | home computer's poll | 673,207 | 461,113 |
| | | bridge of 2 neighbours | 978,553 | 679,345 |
| | replies written, no `Value` tree | home computer's poll | 461,113 | 263,295 |
| | | bridge of 2 neighbours | 679,345 | 440,897 |
| made before anyone asked for it | device UUID and node id made once | home computer's poll | 262,915 | 161,911 |
| | TLS record ciphers left for the first record | one connection, a node's side | 2,266,238 | 2,197,186 |
| | | the same in the firmwares' new profile | 1,826,053 | 1,773,717 |
| a media packet copied on its way to QUIC | datagram built where it is sent from | 60 packets of 40..320 B | 86,741 | 71,233 |
| | frame handed over, not copied | 60 frames of 5..9 KB | 866,692 | 62,864 |

The sixth vein is the firmwares' profile itself:

| crates (firmware `Cargo.toml`) | level | instrument | all at `z` | after | flash |
|---|---|---|---:|---:|---:|
| `aes`, `polyval`, `ghash` and six more | 3 | 48 full packets out, 24 in | 23,868,641 | 18,898,070 | +3,944 B |
| | | 8 connections of 8 small packets | 6,645,666 | 5,585,306 | |
| `p256`, `crypto-bigint` | `s` | 5 signed RPCs | 146,310,656 | 90,694,695 | +1,244 B |
| | | 7 tickets parsed | 1,837,329 | 1,190,001 | |
| `curve25519-dalek` | `s` | 2 X25519 exchanges, both ends | 18,674,272 | 17,171,142 | -828 B |
| | | one Ed25519 signature made, one checked | 6,405,553 | 5,864,258 | |

App image with these lines, C6: 4,341,936 -> 4,346,192 B; S3: 4,404,256 B (all
before the record ciphers below);
the partition is 6 MiB. Not measured: the Xtensa count, and what the longer
AES code does to the S3's instruction cache; both want a board. A generated
cell with two 0x3e0000 app slots has little room, so check the fit there
before copying the lines.

### The TLS record ciphers nobody used

rustls makes a TLS record cipher for each traffic secret of a handshake, four
on each side: two for the handshake, two for the traffic after it. It does so
for a QUIC connection too, which has no records. Each one is an AES key
schedule, one AES block and a GHASH key, dropped unused. The provider's suite
hands out a cipher now that keeps its key and sets itself up at the first
record. A connection to a relay does send records and gets the same bytes and
the same errors as before (compared in `records_are_the_suites_own`, and
`a_tls_connection_still_seals_its_records` against a peer without the
change); `a_quic_handshake_makes_no_record_cipher` counts zero.

A key waits in an `AeadKey`, which is wiped on drop, and is replaced by zeros
when the cipher takes it.

| instrument | profile | before | after |
|---|---|---:|---:|
| a node's side: 18 keys, 9 packets of a sidecar request | firmwares' | 1,826,053 | 1,773,717 |
| that and X25519, Ed25519 of the same connection | firmwares' | 13,439,314 | 13,386,978 |
| a relay's TLS connection, 24 records each way | firmwares' | 11,004,469 | 10,995,236 |
| three whole handshakes, rustls on both ends, x86-64 without AES-NI | firmwares' | 52,898,291 | 52,582,979 |
| a node's side, keys and packets | `z`, fat LTO | 2,043,032 | 1,977,236 |
| a node's side, keys and packets | `s`, fat LTO | 1,704,430 | 1,650,582 |
| a node's side, keys and packets | 3, fat LTO | 1,422,122 | 1,374,470 |
| three whole handshakes, x86-64 | `z`, fat LTO | 53,721,974 | 53,296,306 |
| three whole handshakes, x86-64 | `s`, fat LTO | 49,828,546 | 49,539,009 |
| three whole handshakes, x86-64 | 3, fat LTO | 42,355,781 | 42,110,899 |

The second row is 0.39 %; the fourth, which has everything but noq in it, 0.60 %.

### The tree as a whole

Source changes only, no firmware lines; the anchors match in every cell.

| instrument | `z`, no LTO (firmwares) | `z`, fat LTO | `s`, fat LTO | 3, fat LTO |
|---|---:|---:|---:|---:|
| Manifest, Time, Ticket, Ping, anonymous | 1,753,910 -> 9,619 | 1,747,662 -> 8,959 | 1,087,242 -> 7,298 | 1,042,796 -> 5,172 |
| 3 signed Telemetry, 1 update offer | 112,553,491 -> 110,798,609 | 107,669,446 -> 105,834,455 | 57,662,107 -> 56,581,099 | 50,683,928 -> 49,645,041 |
| 5 signed RPCs | 147,721,299 -> 146,310,921 | 139,173,810 -> 137,434,039 | 73,615,276 -> 72,771,584 | 62,905,805 -> 62,118,808 |
| home computer's poll | 673,209 -> 162,342 | 570,652 -> 149,743 | 472,561 -> 121,712 | 394,706 -> 71,019 |
| 9 status, 1 ping | 577,031 -> 182,923 | 476,181 -> 164,495 | 394,424 -> 131,213 | 300,568 -> 79,570 |
| bridge of 2 neighbours | 899,306 -> 257,741 | 764,749 -> 233,352 | 651,291 -> 189,028 | 538,617 -> 109,550 |
| bridge of 6 neighbours | 3,138,462 -> 727,587 | 2,815,835 -> 695,561 | 2,488,291 -> 582,933 | 2,289,526 -> 329,568 |
| a bridge lists 3 neighbours | 32,535 -> 8,219 | 27,608 -> 7,661 | 12,405 -> 6,256 | 12,119 -> 5,053 |
| 60 packets of 40..320 B | 86,381 -> 74,117 | 51,373 -> 42,106 | 41,243 -> 31,922 | 35,334 -> 20,868 |
| 60 frames of 5..9 KB | 851,644 -> 56,027 | 816,621 -> 24,016 | 755,785 -> 15,647 | 698,989 -> 8,523 |
| 4 tickets minted | 22,769 -> 22,769 | 22,190 -> 22,178 | 24,303 -> 24,303 | 24,020 -> 24,020 |
| 7 tickets parsed | 1,837,324 -> 1,837,329 | 1,830,619 -> 1,830,559 | 1,145,356 -> 1,145,362 | 1,069,588 -> 1,069,626 |

### What these are a share of

A request comes on a connection of its own, and the connection is most of it:
about 12.5 M on each side at `z` (X25519 4.7 M, Ed25519 6.4 M, the packets, and
SHA-256). Against that the owner pin is worth 3.4 % of a request, a bridge's
hex up to 1.9 % (six neighbours) and 0.24 % (two), the typed replies 0.17 to
0.3 %, the byte fields 0.2 % where a bridge lists its neighbours and next to
nothing elsewhere, the UUID about 0.1 %. The large RPC bodies of an earlier
version of this entry (`Call`, `Result`) are not traffic: the node answers
`Call` with `Unsupported`. On the way out a media datagram saves 0.4 % of what
sealing it costs, a camera frame 0.5 %. The header key is 3 % of a full packet
and 6 to 14 % of small ones.

### Bugs found on the way, with tests seen to fail first

- A media source that ended lost its last packets: the handler returned, the
  connection dropped, the queue went with it (4 frames sent, 0 received).
- `Client::subscribe` could not reach its deadline while a packet it was
  reading had stalled.
- A media packet between the path's datagram limit and 1,200 bytes was
  refused by QUIC, counted as a send error and lost; it goes as a stream now.

### Tried and put back

- A frame written behind its own length prefix (e9b4276): 750 instructions a
  request, 0.006 %; 0.06 % on kilobyte bodies nobody sends. Reverted.
- The neighbour table made only for the op that lists it (794babb): 4,800 a
  request on a bridge of two, 7,400 on one of six, 0.04 to 0.06 %. Reverted,
  and `sidecar::handle_with` with it.
- The next key phase's packet keys set up at their first use: not tried, on
  purpose. noq makes them ahead because RFC 9001 section 6.3 asks for it: a
  receiver that sets a key up on seeing the phase bit tells an attacker, by
  its timing, what the protected bit was.
- `sha2` at 3: an update's digest 22,508,645 -> 15,862,273 for 256 KB, a
  handshake's hashing 1,294,569 -> 1,019,485 (2 % of a connection), but
  52 KB more code (`s`: 22 KB for 2 %). Not worth the flash here; worth knowing
  for a part with room to spare.
- `PacketHeader::encode` always inlined: 74,117 -> 72,200 on small packets
  without LTO, but 65,686 -> 67,308 with it.
- base32 five bytes at a time: encoding 22,190 -> 22,355 (worse); decoding by
  table 1,830,595 -> 1,821,087 over seven tickets while minting rose to
  22,811. A ticket's parse is the square root in its DID; a ticket is read
  once per pairing.
- `aes`, `polyval` at `s`: 23,867,488 -> 22,881,678 and 1,044 B smaller; 3 does
  far more for its 4 KB. `p256` at 3: 89,024,772, 1.8 % under `s` for 15 KB.

Fixed 2026-12-30: a neighbour-telemetry subscriber that left was noticed only
at the next telemetry event, so its blocking thread and channel stayed until
then. `MediaSource::poll_packet` waits a bounded time and the node looks at
the subscriber in between. Also: a verified adoption clears the provisional
mark, and both firmware lockfiles match their manifests again.

### Gate

`cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets
-- -D warnings`, `cargo test --locked --workspace` (51 passed) and the core's
four `no_std` checks (riscv32imac and imafc, with and without `alloc`): all
exit 0 on the last source commit; each of the four commits before this entry
also compiles its tests alone. Decoders and handlers compared with the tree
before, four seeds of 20,000 rounds of valid, damaged and random input: same
answers, same errors, on every one. Both mesh firmwares build from these
sources (C6 4,345,536 B, S3 4,403,264 B). Nothing was run on a board.
