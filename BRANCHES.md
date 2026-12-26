# Branch and release rules: ElectroMW/MeshCore

Agreed with the maintainer on 26 December 2026. **Every contributor and coding agent follows this.** Only the maintainer changes it.

## The three branches we release from
| Branch | What it is |
|---|---|
| `repeater-filter-noc-schema-01` ("schema-01") | Only Jason's (jhuebert) filtering, plus the NOC base |
| `repeater-filter-noc-schema-02` ("schema-02") | schema-01 plus Dale's filtering. Nothing goes in that NOC or filtering doesn't need |
| `bbn-brew` | The one BBN branch. Everything else goes here |

`bbn-brew-dev` is retired: never use, recreate or link to it. There is no separate dev branch.

## Target layout (being built)
| Branch | Built from | Goes to |
|---|---|---|
| `upstream_hotfixes` | upstream release + `pr/...` and `hotfix/...` | every build |
| `jhubert_core` | `upstream_hotfixes` + Jason's shared code | the slices and `noc_base` |
| `jhubert_filtering_plus_model`, `jhubert_clock` | `jhubert_core` | schema-01 |
| `noc_base` | `jhubert_core` | schema-01; NOC changes are made here once, then merged down |
| `dale_filtering` | Dale's mirror | `relay_protection` |
| `relay_protection` | `dale_filtering` + `noc_base` | schema-02 and bbn-brew |
| `jhubert_extras`, `dale_extras`, the maintainer's features | the release commit or the matching mirror | bbn-brew only |
| schema-01 -> schema-02 -> bbn-brew | | merged in that direction only |

## Rules
1. **One branch per feature or fix.** It merges after CI passes and someone who didn't build it has reviewed it. Then delete the branch.
2. **Merge down, never sideways or up.** Don't commit the same change to two branches.
3. **Upstream enters only at a release commit** (now v1.19.0, `cc2c3fa0`). Never merge upstream `dev` into our branches. An urgent fix comes in as `pr/<number>-<name>` or `hotfix/<name>`, through `upstream_hotfixes`, and is dropped once a release has it.
4. **Someone else's PR** gets our own `pr/<number>-<name>` branch, cut from the release commit, keeping their authorship.
5. **the maintainer's features** start from the release commit.
6. **Mirrors are exact copies, never edited:** `spam-integration` and `spam9b-full-build` (Dale), `jhubert_fork` (Jason). They only fast-forward. Their work reaches us only when we choose to bring it across.
7. **Never in our builds:** spam model updates over the air. **Not in bbn-brew:** LoRa updates, online updates, second radio.
8. **Standard updates must always work** on normal builds: Bluetooth on nRF52, the Wi-Fi page on ESP32. No special `*_repeater_ota` builds in releases.
9. **The NOC never overrides an admin's setting,** including "off".

## Releases
- A release is a tag on one of the three branches: `bbn-brew-v*`, `noc-schema-01-v*`, `noc-schema-02-v*`. There are no release branches.
- Tags, releases and publishing the flasher site need **the maintainer's OK each time**. So do PRs or issues on other people's repos.
- Before a release: full bench plan passed and a go-live review.
