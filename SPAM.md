# Schema 02 spam scorer

This branch uses Dale Ruane’s Spam9b scorer and bundled model from the NOC
integration build at `c3126429`. It scores decrypted group text using recent
sender, first relay, channel, hop count, payload length and repeated-text
history. The model version is `2026120950`. Scope and packet-filter settings
continue to use jhuebert’s filter.

Enable `filter on`, then start with `filter spam shadow` and check the counters
with `filter spam`. Shadow mode records scores without dropping traffic. Use
`filter spam drop` to drop messages above the configured threshold after the
first 24 hours of observed operation. `filter spam threshold <1-100>` sets the
threshold. It defaults to 90. `filter spam reset` resets the counters.

Admin filter rules take precedence. The working state is allocated when the
first message is scored and released when scoring is switched off. Mode and
threshold are stored in the filter config. Learned history lives in RAM.

`filter spam feed on` enables temporary schema `02` spam settings from trusted
publishers. Each setting expires independently. An admin’s stronger local
policy takes precedence. See [NOC receiver](docs/noc_receiver.md).
