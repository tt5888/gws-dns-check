# GWS DNS Check

Domain information lookup tool — checks registrar, DNS servers, MX, SPF, DKIM, and DMARC records.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate   # Linux/macOS
# venv\Scripts\activate    # Windows
pip install -r requirements.txt
```

## Usage

```bash
python domain_check.py <domain>
```

Example:

```bash
python domain_check.py aceraicloud.com
```
