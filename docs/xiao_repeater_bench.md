# XIAO nRF52840 repeater benchmark

Run the MeshCore repeater on a spare XIAO nRF52840 using USB and a simulated
LoRa radio. No radio module or captured traffic is required. The real nRF52840
CPU, hardware crypto and flash run the repeater, packet filters and admin
handlers. All traffic, identities, channels and clock scenarios are generated
by the benchmark.

## Build and connect

```sh
pio run -e Xiao_nrf52_repeater_bench -t create_uf2
```

Copy `.pio/build/Xiao_nrf52_repeater_bench/firmware.uf2` to the XIAO's UF2
bootloader drive. Open the USB serial port at 115200 baud with LF or CRLF line
endings and send `bench` to list the commands. Use a spare board because flashing
replaces its application. The benchmark uses its own internal-flash region,
separate from the standard MeshCore settings regions. `bench profile reset`
erases the benchmark settings and reboots.

## Measure packet processing

```text
bench run <mixed|advert|group> <interval_us> <count> <decode_pct> <airtime_us>
bench run mixed 500000 120 100 200000
bench run mixed 500000 120 50 200000
bench run mixed 10000000 12 100 200000
bench run advert 20000 128 100 0
bench run group 10000 128 100 0
```

Choose up to 128 inputs, an interval from 1 µs to 10 s, an eligible decode
percentage from 0 to 100, and packet airtime up to 1 s. Failed decodes still
occupy the simulated receiver for their airtime. Zero airtime removes this
constraint and lets you isolate CPU throughput. The summary appears after all
inputs have been offered and the TX queue drains or the five-second drain
window expires. Leave the console quiet during measurement.

## Exercise authenticated admin requests

```text
bench replay off 0 valid
bench replay on 50 valid
bench replay off 0 unset
bench replay on 50 unset
```

The five-minute workload has 50 synthetic background frames in regular bursts
and quiet intervals, plus 17 deliberate decode failures. A simulated companion
logs in, establishes a direct return path, and tries each of `clock mesh`,
`clock`, `get tx`, `get cad` and an authenticated status ping five times.

The second argument is the extra chance of busy activity per simulated CAD
scan, from 0 to 100. CAD scans and busy results are counted separately. The
replay estimates airtime with a fixed SF8, 62.5 kHz, CR 4/5 and 32-symbol
preamble. Use a fresh reboot before an `unset` run to clear the firmware's
RAM-only timestamp state. The summary includes the last transmitted
`clock mesh` reply and its sender timestamp when available.

## Exercise the loaded repeater profile

```text
bench profile reset
bench stress cpu
bench profile loaded
bench stress cpu
bench stress rf
bench stress peak
```

Wait for reboot after resetting the profile and for the summary between runs.
The loaded profile enables 24 filter rules, eight synthetic keyed channels in
addition to Public, advert rate limiting, spam drop, request scoring in shadow
mode, active QoS, model sync, Any Region, Out of Hours, the battery gate, mesh
clock, ham-mode logic, fleet scripts, the bot and the second-preset scheduler.
The simulated battery stays at 3.9 V. Model sync uses the built-in model.

Stress runs include signed advert pairs, explicit filter matches, ordinary
messages, repeated text to exercise spam scoring, an unknown-scope message,
a bot ping and a fleet job. Admin probes exercise the CLI, the status request,
`cli.probe.send` and the prepare step of admin recovery. The profile's filter
hits and feature counters show which paths ran.

| Mode | Workload |
| --- | --- |
| `cpu` | Compressed schedule over roughly 100 seconds, with no radio occupancy or CAD deferrals. |
| `rf` | Same schedule with estimated airtime, decode failures and a 50% extra CAD busy chance. |
| `peak` | Same order packed to about six eligible decodes per second, with airtime off. |

## Read the results

- `offered` counts inputs, `decoded` counts frames delivered by the simulated
  radio, and `errors` counts failed decodes that occupied it. `tx_busy` and
  `rx_busy` count inputs missed while the simulated radio was occupied.
- `forward_actions` counts RX actions that requested forwarding. `tx` counts
  completed simulated transmissions, including replies and adverts. The
  per-command probe counts follow offered → radio RX → decrypted → queued →
  sent. The simulator stops at the repeater's TX completion.
- `mesh_loop`, `service_gap`, `advert_rx` and `non_advert_rx` show the mean,
  a histogram upper bound for p99, and the maximum. Compare those with
  `input_late_max_us`, `queue_peak` and `pool_min_free` for scheduling pressure.
- `mesh_busy_pct` divides measured mesh-loop time by elapsed time for stress
  modes. The loop is serviced up to 1,000 times per second. `rx_handler_pct`
  is already included in that figure. USB work and real radio driver costs
  fall outside this measurement.
- `stall_trace` retains the longest 16 spans of at least 50 ms and prints them
  after the run. Nested spans can describe the same pause. The tracer splits
  access-list saves into opening, removing the old file, writing records and
  closing, and covers dispatch, the repeater loop and other persistence work.
  The first synthetic admin login after reboot can create an ACL entry.
  A returning login may skip the save. Use `bench run` as a no-login control.

Real RF capture, SX1262 SPI and interrupt timing, link delivery at the remote
client, sensor hardware, Wi-Fi and an actual over-the-air update need separate
tests.
