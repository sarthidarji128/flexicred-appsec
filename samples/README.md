# Samples (redacted)

This folder contains **masked, illustrative** samples only.

During the authorized assessment, the SQL‑injection and UNION/error‑based primitives
could read arbitrary rows from the `shop_s15` schema (customer PII, account rows, etc.).
To protect even the lab's synthetic data, **no real dump is published here**. The file
[`masked_customers_sample.json`](masked_customers_sample.json) shows only the *structure*
of the extracted data with every value redacted (`A**** R**`, `ABCP****A`, …).

The extraction *method* is fully documented in
[`../docs/recon/DATA_DUMP_URLS.md`](../docs/recon/DATA_DUMP_URLS.md).
