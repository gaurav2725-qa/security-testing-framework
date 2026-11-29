# Security Testing Framework

A local defensive security example with tests for output encoding, input
limits, security headers, and deny-by-default authorization behavior.

## Run locally

Requires Node.js 20 or newer.

```sh
npm ci
npm test
npm run demo
```

The demo binds only to `127.0.0.1`. Set `DEMO_ADMIN_TOKEN` before starting it
to enable the sample admin route. Use a throwaway local value only; this
instructional application is not suitable for production or public exposure.

In PowerShell:

```powershell
$env:DEMO_ADMIN_TOKEN = 'local-test-token'
npm run demo
```
