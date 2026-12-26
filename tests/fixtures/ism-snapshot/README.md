# Pinned ISM snapshot for skill evals

A fixed copy of the ISM OSCAL releases `v2026.06.18` and `v2026.09.4`, with the
release list as shipped on 2026-11-20. The files are byte for byte the ones
`cyberau-mcp regen ism` wrote to `mcp/asd-ism/data`.

The nightly `skill-data-regen` workflow keeps only the two newest releases in
`mcp/asd-ism/data`, so the shipped set changes whenever ASD publishes a release
(#413). The `ism-controls-oscal` and `pspf-risk-assessment` evals and the
release-in-force tests read this copy through `CYBERAU_ISM_SNAPSHOT` instead, so
their quoted control text, release tags and catalogue SHA-256 values stay valid.

Do not refresh these files from the shipped data. If an eval needs a newer
release, add it here as a new directory and add its row to `releases.json`.

Information Security Manual content is published by the Australian Signals
Directorate. See `mcp/asd-ism/SOURCE.md` for the source and licence.
