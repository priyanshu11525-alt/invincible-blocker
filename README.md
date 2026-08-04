# InvincibleBlocker 🛡️

A lightweight, high-performance DNS-over-HTTPS (DoH) proxy daemon written in Go designed to enforce system-wide content filtering, SafeSearch, and domain blocking.

## Features

- **System-Wide Filtering:** Operates at the network layer, affecting all browsers (including newly installed ones) and background applications.
- **Encrypted DoH Outbound:** Uses RFC 8484 DNS-over-HTTPS over TLS (Port 443) to prevent ISP spoofing, network tampering, and local VPN DNS bypasses.
- **Enforced SafeSearch:** Rewrites search queries for Google, Bing, and DuckDuckGo to strict SafeSearch IPs to eliminate adult image/video preview leaks.
- **Zero API Keys Required:** Uses free, privacy-preserving family resolvers by default.

---

## Installation & Setup

### Prerequisites

- [Go 1.22+](https://go.dev/dl/) installed on your system.

### 1. Build from Source

```bash
git clone [https://github.com/yourusername/invincible-blocker.git](https://github.com/yourusername/invincible-blocker.git)
cd invincible-blocker
go mod tidy
go build -o invincible-blocker
