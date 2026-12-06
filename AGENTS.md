- Implement archive, filesystem, binary-format, and debugging protocol support
  in Go using trex file, byte-channel, event, and clock abstractions.
- Repository code and committed scripts must not delegate supported
  functionality to host parsing, mounting, extraction, conversion, debugger,
  or image-building tools.
- Production-code exceptions for launching external processes are QEMU acting
  as the emulator/debugging target and FFmpeg solely for encoding QEMU video
  recordings. Stream frames and encoded output through pipes/in-memory
  abstractions, never intermediate host files. This does not authorize arbitrary
  FFmpeg commands or other host conversion tools. QEMU or guest software must
  not substitute for missing image construction, parsing, or conversion logic.
- Do not extract inputs or create host files to transfer intermediate data
  between processing stages. Explicit final outputs requested by the user,
  including complete disk images, screenshots, traces, and reports, are
  allowed.
- A final output must be useful independently of the processing pipeline. Do
  not relabel intermediate data as a final output or debugging artifact.
- Keep stable APIs independent of operating-system paths, processes, and
  sockets so the core can be ported to browsers and other constrained
  environments. Native details belong behind backend interfaces.
- Persistent caches are shared infrastructure, not debugging tools. Reuse the
  existing ones (the `open()` host file cache in `local/cache`, the native
  source-range and derived caches, in-memory byte caches). Do not create new
  cache directories, per-run or per-experiment cache roots, cache-key variants,
  or larger budgets to speed up or isolate an investigation. A new persistent
  cache needs a cost repeated across real runs, stores only original source
  bytes or verified outputs, and has a size bound with eviction.
- These are completion requirements, not preferences. Implementation
  difficulty, a missing library, or the availability of an easier host tool
  does not permit a wrapper, reduced scope, external fallback, or
  filesystem-based workaround. Implement and verify missing capabilities
  directly.
- Do not write down the version, size, or digest of a package from a rolling
  repository such as an Alpine release mirror. The mirror removes a version
  soon after its successor is published, so the pin stops working without a
  code change. Name the package and take the version the signed index lists
  (`archive.alpine_packages`, or `current_packages` in
  `@stdlib//unix:alpine.star`). Do not add a pin for reproducibility or
  regression identity either: authenticate against the signed index.
