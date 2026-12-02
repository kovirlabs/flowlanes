# flowlanes

**Status: pre-alpha.** The collector is built: it decodes NetFlow v5, v9 and IPFIX
and writes JSON lines without losing anything silently. The Wazuh pack and the
anomaly detectors are planned and not built yet.

Routers and gateways export summaries of the connections they carry, as NetFlow or
IPFIX. flowlanes collects those summaries and treats them as security data. It has two
halves:

1. **A collector** that receives, decodes and writes flow records, and counts every
   record it cannot decode instead of dropping it quietly. *(Built.)*
2. **An anomaly engine** with detectors that read the flow stream and raise alerts that
   explain themselves: scans, new talkers, unusual volume, beaconing. *(Planned.)*

It feeds [Wazuh](https://wazuh.com) first. Wazuh has no NetFlow module, so flowlanes
writes JSON events and will ship the Wazuh decoders and rules that read them. The
output is plain JSON lines, so Elastic, Security Onion, Zabbix or
[rulelanes](https://github.com/kovirlabs/rulelanes) can read it too.

Part of the paralanes project. The collector's stages run on pinned CPU cores through
[stagelanes](https://github.com/kovirlabs/stagelanes); beaconing detection will use the
FFT in [bytelanes](https://github.com/kovirlabs/bytelanes).

## What works now

- **Decoding** of NetFlow v5, NetFlow v9 (RFC 3954) and IPFIX (RFC 7011). This
  includes templates scoped per exporter and domain, options templates,
  variable-length fields, data that arrives before its template (held, then
  released), template timeouts, and sequence-gap tracking. Elements flowlanes does
  not know, including enterprise elements, are kept as ID and raw bytes.
- **Cross-checked:** the same generated packets sent to
  [goflow2](https://github.com/netsampler/goflow2) decode to the same field values.
- **No silent loss:** malformed packets, records without a template, sequence gaps
  and read errors are each counted. Records in equals records out plus counted
  rejects, and `collect` exits with an error if its final counts don't balance.
- **A staged collector:** receive, decode, encode and output stages, each on its own
  pinned core.
- **Tested on a real UniFi gateway's IPFIX export:** every record decoded, none
  rejected. What the gateway sends is described, by structure only, in
  [docs/unifi.md](docs/unifi.md).
- **Throughput,** measured on loopback on a Ryzen 7 5700X under Windows 11: about
  960,000 records/s with no loss, with loss starting from 1.2 million records/s. The
  run files are in [runs/ryzen/](runs/ryzen/), and the details are in
  [docs/status/M2.md](docs/status/M2.md).

## Use it

```sh
cargo run --release -p flowlanes -- collect --out flows.jsonl   # listen on UDP 2055, write JSON lines
cargo run -p flowlanes -- decode <file>                         # decode a file of export packets
cargo run -p flowlanes -- generate --help                       # generated packets for tests and load
```

`collect` listens on `0.0.0.0:2055` by default and prints its counters as JSON on
stderr while it runs and when it stops. Add `--log-templates` to see each template
an exporter sends.

The workspace uses a path dependency on `stagelanes`, so check it out next to this
repo:

```
stagelanes/  flowlanes/
```

## Crates

| Crate | What it holds |
| --- | --- |
| `flowlanes-wire` | Decoding for v5, v9 and IPFIX, the element registry and the template store |
| `flowlanes-gen` | Generated export packets: valid traffic, a UniFi-shaped export, malformed packets |
| `flowlanes-pipe` | The staged collector on `stagelanes` |
| `flowlanes-bench` | Load runs that write run files |
| `flowlanes` | The CLI: `decode`, `generate`, `collect` |

## Roadmap

| Milestone | What it delivers | State |
| --- | --- | --- |
| M0 | Survey of existing collectors and the UniFi export | Done |
| M1 | Wire decoding and generator, cross-checked with goflow2 | Done |
| M2 | Staged collector, throughput measured | Done |
| M3 | Wazuh pack: decoders and rules, checked with `wazuh-logtest` | Planned |
| M4 | Detectors: horizontal and vertical scan, new talker, new destination, volume, fan-out | Planned |
| M5 | Detectors: beaconing, long-lived flows, DNS and ICMP tunnel volume | Planned |
| M6 | sFlow input and a metrics output | Planned |

The full design is in [docs/SPEC.md](docs/SPEC.md). [docs/landscape.md](docs/landscape.md)
compares the existing collectors.

## Limits

- Flow records carry no payload, so the detectors will see behaviour, not content.
- Sampled export weakens every detector. Turn sampling off on the exporter if you can.
- Encrypted DNS hides the tunnel signal.
- flowlanes does not capture packets, keep a flow database, draw dashboards or block
  traffic. Zeek and Suricata inspect packets; flowlanes leaves that to them.

No captures or flow records from a real network are kept in this repo. Tests use
generated flows.

## License

Apache-2.0. See [LICENSE](LICENSE).
