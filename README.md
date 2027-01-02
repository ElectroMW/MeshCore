# MeshCore, NOC schema 02 (Plus)

This is the **NOC schema 02** release of [ElectroMW/MeshCore](https://github.com/ElectroMW/MeshCore): standard
MeshCore v1.19.0 with jhuebert's packet filter, Dale Ruane's filtering and spam scorer, relay protection, clock
sync from the mesh and the NOC receiver, and nothing else added.

- **Installing it?** Follow the [release notes](./RELEASE_NOTES.md) from the top, and read what changed from earlier versions.
- **The filter:** [FILTER.md](./FILTER.md). **The spam scorer:** [SPAM.md](./SPAM.md). **The NOC receiver:**
  [docs/noc_receiver.md](./docs/noc_receiver.md).
- **Board notes** (Station G2 and G3 build settings, and which ESP32 boards keep their settings over USB):
  [PARTITIONS.md](./PARTITIONS.md#board-notes).

## Getting the firmware

Download it from the [Releases page](https://github.com/ElectroMW/MeshCore/releases). For a new board, use
the [web flasher](https://meshcore-flasher.thebuzzard.uk), which works over USB.

**Moving an ESP32 repeater from standard MeshCore? Update it over Wi-Fi.** On most boards USB keeps the
identity and settings too, if you don't choose a full erase. [PARTITIONS.md](./PARTITIONS.md) lists the boards
where it doesn't. nRF52 boards, such as the RAK4631, update over Bluetooth. The steps are in the
[release notes](./RELEASE_NOTES.md).

Some boards that standard MeshCore supports have no file here. See
[Boards this build doesn't support](#boards-this-build-doesnt-support).

What follows is the standard MeshCore README.

<!-- unsupported-boards:start -->
## Boards this build doesn't support

Standard MeshCore has firmware for these boards, but this build ships no file for them. You won't find a download for them in the release, and the release build leaves them out rather than publish firmware that can't run.

### Boards with too little program space

These boards use the STM32WL chip, which has 256 KB of program space. The repeater firmware in this build is far bigger than that, so it can't be built for them.

- **LilyGo T3-STM32** (`LilyGo_T3_STM32_repeater`): no repeater firmware (about 78 KB too big). Still in the release as companion radio firmware.
- **LilyGo T3-STM32 with INA219 power monitor** (`LilyGo_T3_STM32_repeater_ina219`): no repeater firmware (about 82 KB too big). Still in the release as companion radio firmware.
- **RAKwireless RAK3172 (RAK3x72)** (`RAK_3x72_repeater`): no repeater firmware (about 62 KB too big). Still in the release as companion radio firmware.
- **Seeed Wio-E5 dev board** (`wio-e5_repeater`): no repeater firmware (about 62 KB too big). Still in the release as companion radio firmware.
- **Seeed Wio-E5 mini** (`wio-e5-mini_repeater`): no repeater firmware (about 69 KB too big). Still in the release as companion radio firmware.
- **ST NUCLEO-WL55JC dev board** (`nucleo_wl55jc_repeater`): no repeater firmware (about 59 KB too big). Still in the release as companion radio and room server firmware.
- **Tiny Relay** (`Tiny_Relay_repeater`): no repeater firmware (about 62 KB too big). Still in the release as companion radio firmware.

### Companions that are too big for the board

The Bluetooth companion firmware is bigger than the 1.25 MB slot these boards have for it. Standard MeshCore's own version is too big as well, and isn't in its releases either.

- **B&Q Station G2** (`Station_G2_companion_radio_ble`): no Bluetooth companion radio firmware (about 17 KB too big). Still in the release as repeater, USB companion radio and room server firmware.
- **B&Q Station G3** (`Station_G3_ESP32_companion_radio_ble`): no Bluetooth companion radio firmware (about 18 KB too big). Still in the release as repeater, USB companion radio and room server firmware.

### Companions that don't compile

The companion firmware clashes with the library that runs this board's solar charger, so it doesn't compile. Standard MeshCore has the same fault, and has no companion for this board in its releases either.

- **Heltec MeshSolar** (`Heltec_mesh_solar_companion_radio_ble`): no Bluetooth companion radio firmware. Still in the release as repeater and room server firmware.
- **Heltec MeshSolar** (`Heltec_mesh_solar_companion_radio_usb`): no USB companion radio firmware. Still in the release as repeater and room server firmware.

This build only makes repeater, room server and companion radio (USB and Bluetooth) firmware. Other kinds of firmware that standard MeshCore offers for some boards, such as KISS modem, sensor, terminal chat and Wi-Fi, Ethernet or serial companions, aren't built here.

<!-- unsupported-boards:end -->

## About MeshCore

MeshCore is a lightweight, portable C++ library that enables multi-hop packet routing for embedded projects using LoRa and other packet radios. It is designed for developers who want to create resilient, decentralized communication networks that work without the internet.

## 🔍 What is MeshCore?

MeshCore now supports a range of LoRa devices, allowing for easy flashing without the need to compile firmware manually. Users can flash a pre-built binary using tools like Adafruit ESPTool and interact with the network through a serial console.
MeshCore provides the ability to create wireless mesh networks, similar to Meshtastic and Reticulum but with a focus on lightweight multi-hop packet routing for embedded projects. Unlike Meshtastic, which is tailored for casual LoRa communication, or Reticulum, which offers advanced networking, MeshCore balances simplicity with scalability, making it ideal for custom embedded solutions, where devices (nodes) can communicate over long distances by relaying messages through intermediate nodes. This is especially useful in off-grid, emergency, or tactical situations where traditional communication infrastructure is unavailable.

## ⚡ Key Features

* Multi-Hop Packet Routing
  * Devices can forward messages across multiple nodes, extending range beyond a single radio's reach.
  * Supports up to a configurable number of hops to balance network efficiency and prevent excessive traffic.
  * Nodes use fixed roles where "Companion" nodes are not repeating messages at all to prevent adverse routing paths from being used.
* Supports LoRa Radios – Works with Heltec, RAK Wireless, and other LoRa-based hardware.
* Decentralized & Resilient – No central server or internet required; the network is self-healing.
* Low Power Consumption – Ideal for battery-powered or solar-powered devices.
* Simple to Deploy – Pre-built example applications make it easy to get started.

## 🎯 What Can You Use MeshCore For?

* Off-Grid Communication: Stay connected even in remote areas.
* Emergency Response & Disaster Recovery: Set up instant networks where infrastructure is down.
* Outdoor Activities: Hiking, camping, and adventure racing communication.
* Tactical & Security Applications: Military, law enforcement, and private security use cases.
* IoT & Sensor Networks: Collect data from remote sensors and relay it back to a central location.

## 🚀 How to Get Started

- Watch the [MeshCore QuickStart Playlist](https://www.youtube.com/watch?v=iaFltojJrAc&list=PLshzThxhw4O4WU_iZo3NmNZOv6KMrUuF9) by The Comms Channel
- Watch the [MeshCore Technical Presentation](https://www.youtube.com/watch?v=OwmkVkZQTf4) by Liam Cottle.
- Read through our [Frequently Asked Questions](./docs/faq.md) and [Documentation](https://docs.meshcore.io).
- Flash the MeshCore firmware on a supported device.
- Connect with a supported client.

For developers:

- Install [PlatformIO](https://docs.platformio.org) in [Visual Studio Code](https://code.visualstudio.com).
- Clone and open the MeshCore repository in Visual Studio Code.
- For the LilyGO T3 STM32, see the [board build and flashing guide](./variants/lilygo_t3_stm32/README.md).
- See the example applications you can modify and run:
  - [Companion Radio](./examples/companion_radio) - For use with an external chat app, over BLE, USB or Wi-Fi.
  - [KISS Modem](./examples/kiss_modem) - Serial KISS protocol bridge for host applications. ([protocol docs](./docs/kiss_modem_protocol.md))
  - [Simple Repeater](./examples/simple_repeater) - Extends network coverage by relaying messages.
  - [Simple Room Server](./examples/simple_room_server) - A simple BBS server for shared Posts.
  - [Simple Secure Chat](./examples/simple_secure_chat) - Secure terminal based text communication between devices.
  - [Simple Sensor](./examples/simple_sensor) - Remote sensor node with telemetry and alerting.

The Simple Secure Chat example can be interacted with through the Serial Monitor in Visual Studio Code, or with a Serial USB Terminal on Android.

## ⚡️ MeshCore Flasher

We have prebuilt firmware ready to flash on supported devices.

- Launch https://meshcore.io/flasher
- Select a supported device
- Flash one of the firmware types:
  - Companion, Repeater or Room Server
- Once flashing is complete, you can connect with one of the MeshCore clients below.

## 📱 MeshCore Clients

**Companion Firmware**

The companion firmware can be connected to via BLE, USB or Wi-Fi depending on the firmware type you flashed.

- Web: https://app.meshcore.nz
- Android: https://play.google.com/store/apps/details?id=com.liamcottle.meshcore.android
- iOS: https://apps.apple.com/us/app/meshcore/id6742354151?platform=iphone
- NodeJS: https://github.com/liamcottle/meshcore.js
- Python: https://github.com/fdlamotte/meshcore-cli

**Repeater and Room Server Firmware**

The repeater and room server firmware can be set up via USB in the web config tool.

- https://config.meshcore.io

They can also be managed via LoRa in the mobile app by using the Remote Management feature.

## 🛠 Hardware Compatibility

MeshCore is designed for devices listed in the [MeshCore Flasher](https://meshcore.io/flasher)

## 📜 License

MeshCore is open-source software released under the MIT License. You are free to use, modify, and distribute it for personal and commercial projects.

## Contributing

Please submit PR's using 'dev' as the base branch!
For minor changes just submit your PR and we'll try to review it, but for anything more 'impactful' please open an Issue first and start a discussion. It is better to sound out what it is you want to achieve first, and try to come to a consensus on what the best approach is, especially when it impacts the structure or architecture of this codebase.

Here are some general principles you should try to adhere to:
* Keep it simple. Please, don't think like a high-level lang programmer. Think embedded, and keep code concise, without any unnecessary layers.
* No dynamic memory allocation, except during setup/begin functions.
* Use the same brace and indenting style that's in the core source modules. (A .clang-format is probably going to be added soon, but please do NOT retroactively re-format existing code. This just creates unnecessary diffs that make finding problems harder)

Help us prioritize! Please react with thumbs-up to issues/PRs you care about most. We look at reaction counts when planning work.

### Running unit tests

To run unit tests, run the following command:

```bash
pio test --environment native --verbose
```

## Road-Map / To-Do

There are a number of fairly major features in the pipeline, with no particular time-frames attached yet. In very rough chronological order:
- [X] Companion radio: UI redesign
- [X] Repeater + Room Server: add ACL's (like Sensor Node has)
- [X] Standardise Bridge mode for repeaters
- [ ] Repeater/Bridge: Standardise the Transport Codes for zoning/filtering
- [X] Core + Repeater: enhanced zero-hop neighbour discovery
- [ ] Core: round-trip manual path support
- [ ] Companion + Apps: support for multiple sub-meshes (and 'off-grid' client repeat mode)
- [ ] Core + Apps: support for LZW message compression
- [ ] Core: dynamic CR (Coding Rate) for weak vs strong hops
- [ ] Core: new framework for hosting multiple virtual nodes on one physical device
- [ ] V2 protocol spec: discussion and consensus around V2 packet protocol, including path hashes, new encryption specs, etc

## 📞 Get Support

- Report bugs and request features on the [GitHub Issues](https://github.com/meshcore-dev/meshcore/issues) page.
- Find additional guides and components on [my site](https://buymeacoffee.com/ripplebiz).
- Join [MeshCore Discord](https://meshcore.gg) to chat with the developers and get help from the community.
