# Changelog

All notable changes to this repository are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed

- On macOS (`pf`) and Linux (`nftables`), the firewall rules for the server address now restrict traffic to root TCP and UDP sockets (Linux outbound `meta l4proto { tcp, udp } meta skuid 0 accept`, inbound `meta l4proto { tcp, udp } accept`).

## [1.1.0] - 2026-12-16

### Versioning

First public release. Versions 0.x.y were pre-release builds and 1.0.x the
internal stable releases; 1.1.0 is everything collected together for the
open-source release. Tags before 1.1.0 are not published.

### Added

- First public release.
