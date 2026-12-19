# Changelog

## 0.1.3 - 2026-12-19

- Match the module name in folded stacks even when its filename contains a semicolon. Both the map stem and an explicit `--module` use the same substitutions as the sampler.

## 0.1.2 - 2026-12-19

- Folded output replaces `;` in thread and module names with `,` and control characters with spaces, so such a name no longer splits its stack into extra frames or lines.

## 0.1.1 - 2026-12-07

- Group sampled stacks by thread before rendering reports.
- Harden map symbolization and Windows sampling.

## 0.1.0 - 2026-11-26

First release.

- In-process Windows x64 stack sampler (`Sampler`, `Config`) that pauses the threads it matches, copies their stacks and unwinds the copies after resuming them, classifying each sample as on-CPU or waiting.
- Rolling stall recorder (`Ring`, `Sampler::dump_recent`, `DumpHandle`) that writes the last seconds of samples as folded stacks, a text report and a module list.
- Processor placement readings (`PlacementMode`, `Placement`) on Windows 11, reporting efficiency-core time, core migrations and shared physical cores for highlighted and busiest threads.
- MSVC `/MAP` symbolizer (`parse_map`, `symbolize`) and the `mapsample symbolize` command, on every platform.
- Configuration from the environment (`MAPSAMPLE`, `MAPSAMPLE_WINDOW`, `MAPSAMPLE_PLACEMENT`, `MAPSAMPLE_HIGHLIGHT`) or any prefix (`Config::from_env_prefix`).
