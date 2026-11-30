# Security Policy

- **Zero Runtime Dependencies:** Pure ECMAScript Modules (`Node >= 18` & Web Crypto API `crypto.subtle`) eliminating transitive npm supply-chain exposure.
- **Strict Client-Side Isolation:** Browser studio enforces `Content-Security-Policy: connect-src 'none'`; documents never leave local memory.
- **Vulnerability Disclosure:** Report security issues to `info@utilvo.com`.
