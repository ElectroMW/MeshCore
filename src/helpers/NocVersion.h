#pragma once

// The version `noc caps` reports as fw=. Each NOC release line sets its own:
// change it with the release tag (tag bbn-brew-v0.7.0 -> "bbn-brew-v0.7.0", at most 24 characters), with BbnBrewVersion.h.
// noc-schema-01-v1.0.0 has no `noc caps` command at all.
#ifndef NOC_FIRMWARE_VERSION
#define NOC_FIRMWARE_VERSION "bbn-brew-v0.8.0-dev.1"
#endif
