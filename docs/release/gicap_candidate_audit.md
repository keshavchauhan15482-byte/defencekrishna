# GICAP candidate source audit

Official source: Universidad de Burgos, CyberFlowIoT-GICAP, DOI
10.71486/DYXT-2R24, CC BY 4.0. Data article DOI 10.1016/j.dib.2026.112717.
Publisher describes 3,617,388 flows, per-session raw captures and flows,
attack metadata and capture-to-window manifests. These are flow counts, not
independent incidents. This branch only audits ZIP directory metadata using
bounded HTTP ranges (8 MiB maximum, 32 requests), not capture contents.
The actual archive checksum, session lineage, feature compatibility and
incident eligibility remain unverified. The external URL may not support
range access or a strong ETag; fail closed rather than silently retrieving a
large archive. No training, evaluation, enforcement or production deployment.
Related preregistration issue #136.
