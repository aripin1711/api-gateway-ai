# APIGatewayAI

An AI-powered API Gateway with intelligent rate limiting, load balancing, circuit breaking, and request routing.

## Features

- **Smart Routing**: Pattern-based request routing with path matching, method filtering, and header-based routing
- **Rate Limiting**: Multiple algorithms (token bucket, sliding window, fixed window, leaky bucket)
- **Load Balancing**: Round-robin, weighted round-robin, least connections, random, IP hash strategies
- **Circuit Breaking**: Automatic failure detection with configurable thresholds and recovery
- **Middleware Pipeline**: Extensible middleware chain for request/response processing
- **Authentication**: JWT, API key, and HMAC-based authentication
- **Caching**: LRU and TTL-based response caching with invalidation
- **AI Agents**: Traffic analysis, threat detection, optimization, and anomaly monitoring

## Project Structure

```
src/
  gateway/
    router.py          - Request routing and path matching
    rate_limiter.py    - Rate limiting algorithms
    load_balancer.py   - Load balancing strategies
    circuit_breaker.py - Circuit breaker pattern
    middleware.py       - Middleware pipeline
    auth.py            - Authentication handlers
    cache.py           - Response caching
    logger.py          - Structured logging
  core/
    config.py          - Configuration management
    models.py          - Data models
    engine.py          - Gateway engine
  agents/
    traffic_analyzer.py - Traffic pattern analysis
    threat_detector.py  - Security threat detection
    optimizer.py        - Performance optimization
    anomaly_monitor.py  - Anomaly detection
tests/
  conftest.py          - Test fixtures
  test_gateway.py      - Comprehensive test suite
```

## Installation

```bash
pip install -r requirements.txt
```

## Running Tests

```bash
python -m pytest tests/ --tb=short -q
```

## Usage

```python
from src.core.engine import GatewayEngine
from src.core.config import GatewayConfig

config = GatewayConfig()
engine = GatewayEngine(config)
engine.start()
```
