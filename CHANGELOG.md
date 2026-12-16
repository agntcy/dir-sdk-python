# Changelog

[agntcy/dir]: https://github.com/agntcy/dir
[agntcy/dir-sdk-python]: https://github.com/agntcy/dir-sdk-python

## Unreleased

## 1.9.3 (2026-12-15)

This is an SDK-only release. It still targets the Directory v1.9.2 API; there is no Directory v1.9.3, and SDK versions can run ahead of Directory's.

### Fixed

- x509 mode follows SPIFFE X.509-SVID rotation: the client channel is rebuilt from the `X509Source` whenever SPIRE
  rotates the SVID or the trust bundle, so a long-lived `Client` keeps connecting after the SVID it started with has
  expired. Replaced channels are closed after a 10 minute grace period, so running streams are not cancelled.

### Added

- `Config.spiffe_svid_timeout` (`DIRECTORY_CLIENT_SPIFFE_SVID_TIMEOUT`, default 30 seconds) bounds the wait for the
  first X.509-SVID. It was a fixed 60 seconds before, so the default is now shorter; set it to 60 to keep the old wait.
- `Client.close()` releases the channel and, in x509 mode, stops following the Workload API.

## 1.9.2 (2026-11-27)

### Added

- `RuntimeClient` for the runtime discovery API (`agntcy.dir.runtime.v1.DiscoveryService`): `get_workload` and `list_workloads` (with all `ListWorkloadsRequest` filters). It connects to dir-runtime's own address, separately from `Client`, so Directory credentials are never sent to it. Models are exposed as `agntcy.dir_sdk.models.runtime_v1`.

## 1.8.1 (2026-10-21)

### Changed

- **Breaking:** `client.sign` and `client.verify` now run natively in Python (cosign-compatible key signing, Sigstore keyless signing via the `sigstore` package, and local verification from the store referrers) instead of invoking `dirctl`. `Config.dirctl_path`, `Config.docker_config`, `DockerConfig` and the `DIRCTL_PATH`/`DIRCTL_IMAGE`/`DIRCTL_IMAGE_TAG` environment variables were removed.

## 1.8.0 (2026-10-16)

### Changed

- **Breaking:** use identity instead of naming (#146).
- Updated buf-generated SDK dependencies to track [agntcy/dir][agntcy/dir] `v1.8.0`.
- Bumped the directory chart and `dirctl` image used in CI to `v1.8.0`.

## 1.7.0 (2026-09-04)

### Changed

- Updated buf-generated SDK dependencies to track [agntcy/dir][agntcy/dir] `v1.7.0`.
- Bumped the directory chart and `dirctl` image used in CI to `v1.7.0`.

## 1.5.0 (2026-06-18)

### Added

- `AIFinderService` client methods: `list_agents`, `get_agent`, `export_agent`, and `get_well_known_catalog`.
- `catalog_v1` model re-exports for AI Catalog protobuf types.
- Integration tests for AI Finder against catalog-projectable OASF records.

### Changed

- Updated buf-generated SDK dependencies to track [agntcy/dir][agntcy/dir] `v1.5.0`.
- Bumped the directory chart and `dirctl` image used in CI to `v1.5.0`.

## 1.4.0 (2026-06-12)

### Added

- `search_routing` for network-wide `RoutingService.Search`.
- `delete_referrer` for `StoreService.DeleteReferrer`.
- Annotation-based search support (`RECORD_QUERY_TYPE_ANNOTATION`) in tests and examples.

### Changed

- Updated buf-generated SDK dependencies to track [agntcy/dir][agntcy/dir] `v1.4.0`.
- Bumped the directory chart and `dirctl` image used in CI to `v1.4.0`.

## 1.3.0 (2026-05-12)

### Changed

- Updated `agntcy-dir-grpc-python` and `agntcy-dir-protocolbuffers-python`
  buf-generated SDKs to track [agntcy/dir][agntcy/dir] `v1.3.0`.
- Bumped the directory chart and `dirctl` image used in CI to `v1.3.0`.

### Removed

- Removed unused `.cz.toml` Commitizen configuration.

## 1.2.1 (2026-04-15)

### Added

The Directory Python SDK has been migrated from the [agntcy/dir][agntcy/dir]
repository to the [agntcy/dir-sdk-python][agntcy/dir-sdk-python] repository.
