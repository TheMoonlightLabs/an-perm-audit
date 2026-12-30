# PermAudit — Permissions-Policy Auditor

Parse, grade, and harden HTTP `Permissions-Policy` headers to enforce least-privilege browser API access.

## Features
- **Live Parser & Grader (`POST /api/analyze`)**: Parses structured `Permissions-Policy` directives, flags legacy `Feature-Policy` syntax, detects insecure `http://` origins and wildcard `*` allowlists, and scores coverage of critical hardware/sensor APIs (`camera`, `microphone`, `geolocation`, `usb`, `serial`, `hid`, `display-capture`, etc.).
- **One-Click Hardening**: Generates a least-privilege `Permissions-Policy` header preserving valid `self` and `https://` allowlists while locking down unused high-risk APIs.
- **Health Endpoint**: `GET /health` returns `{"ok":true}`.

## Deployment
Deploy directly as a zero-dependency ES module Cloudflare Worker.