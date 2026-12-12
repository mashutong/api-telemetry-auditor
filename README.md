# Concurrent API Telemetry & Fake-HTTP-200 Auditor

![Architecture & Benchmark Preview](docs/preview.png)


Zero-dependency Python auditor that sweeps APIs and data endpoints concurrently and flags silent production failures—especially **HTTP 200 WAF stubs** and **embedded CAPTCHA pages** that break naive health checks.

## Features
- Concurrent `ThreadPoolExecutor` sweeps with per-endpoint timeouts
- Strict `HEALTHY | FAKE_200_SUSPECT | BLOCKED | ERROR` classification
- Detects tiny 200 stubs, JSON schema drift, and Cloudflare / DataDome / PerimeterX / Akamai headers
- Offline deterministic `unittest` suite included

```bash
python3 -m unittest discover -s tests -v
```
