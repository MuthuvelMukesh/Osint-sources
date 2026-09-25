# OSINT Platform Python SDK

Minimal, thin `httpx`-based client SDK for the OSINT Intelligence Platform. Automatically handles `X-API-Key` headers and unwraps the platform's standard `envelope(data, evidence, errors, status)` structure.

## Quickstart Examples

### 1. Scan a Domain (Passive by Default)
```python
from sdk import OSINTClient

client = OSINTClient("http://localhost:8000", api_key="osint_your_api_key")
result = client.scan_domain("example.com")
print(result["subdomains"])
```

### 2. Retrieve Evidence Records
```python
from sdk import OSINTClient

client = OSINTClient("http://localhost:8000", api_key="osint_your_api_key")
evidence = client.get_evidence()
print(f"Total evidence records: {len(evidence)}")
```

### 3. Explain a Relationship's Evidence Chain
```python
from sdk import OSINTClient

client = OSINTClient("http://localhost:8000", api_key="osint_your_api_key")
explanation = client.explain_relationship("rel_12345678")
print(f"Reason: {explanation['reason']}")
```

### 4. Submit an Async Batch Job
```python
from sdk import OSINTClient

client = OSINTClient("http://localhost:8000", api_key="osint_your_api_key")
batch = client.start_batch([{"type": "domain", "value": "example.com"}, {"type": "ip", "value": "1.1.1.1"}])
status = client.get_batch_status(batch["job_id"])
print(status["status"])
```

### 5. Check Live Community Threat Feeds
```python
from sdk import OSINTClient

client = OSINTClient("http://localhost:8000", api_key="osint_your_api_key")
threat = client.scan_threat("malicious-domain.com")
print(f"Overall verdict: {threat['overall']}")
```
