#pragma once

// The version `noc caps` reports as fw=. Each NOC release line sets its own:
// change it with the release tag (tag noc-schema-02-v2.0.0 -> "schema-02-v2.0.0").
// noc-schema-01-v1.0.0 has no `noc caps` command at all.
#ifndef NOC_FIRMWARE_VERSION
#define NOC_FIRMWARE_VERSION "schema-02-v2.0.0-dev.1"
#endif
