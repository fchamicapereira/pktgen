# DPDK traffic generator

## Dependencies

| Application | Version |
| ----------- | ------- |
| cmake       | >=3.16  |
| meson       | 1.3.1   |
| DPDK        | 22.11   |

## System library dependencies:
- libzstd-dev
- libpcap-dev 

## Installation instructions

1. Run `setup.sh` to install dependencies locally.
   - **Note:** you only need to run this once to install the dependencies.
2. Build with meson by running `build.sh`.
3. Source the paths file: `source paths.sh`.
4. Run `Debug/bin/pktgen` or `Release/bin/pktgen`.

## Running

Like every DPDK application, one must go through the EAL arguments first, and only then consider the application specific arguments, like such:

```
$ sudo ./Debug/bin/pktgen $EAL_ARGS -- $PKTGEN_ARGS
```

To bring up the help menu from pktgen specifically, one can use a testing EAL configuration:

```
$ sudo ./Debug/bin/pktgen --no-huge --no-shconf --vdev "net_tap0,iface=test_rx" --vdev "net_tap1,iface=test_tx" -- --help
```

## SYN flood mode

By default pktgen sends UDP packets. With `--tcp-syn` **every packet is a TCP
SYN** (fixed sequence number, no handshake, no state, no TCP checksum): this is
a SYN flood, not TCP traffic. Flows are still identified by the 4-tuple, and all
the other knobs (flows, distribution, churn, rate, packet size) apply unchanged.
It is incompatible with `--kvs-mode`.

## Testing

Example pktgen configuration (for testing purposes):

```
$ sudo ./Debug/bin/pktgen -m 8192 --no-huge --no-shconf --vdev "net_tap0,iface=test_rx" --vdev "net_tap1,iface=test_tx" -- --tx 1 --rx 0 --tx-cores 4 --total-flows 16 --dist zipf --zipf-param 1.26
```