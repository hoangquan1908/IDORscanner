# idorscanner

> Fast, flexible IDOR / BOLA vulnerability scanner for web APIs and applications.

`idorscanner` automatically detects Insecure Direct Object Reference (BOLA) vulnerabilities by mutating numeric IDs and UUIDs across query parameters, URL path segments, and JSON request bodies — then comparing responses against a baseline to flag unauthorized access.

---

## Features

- **Three mutation vectors** — query params, path segments, JSON body fields
- **UUID support** — detects and mutates both numeric IDs and UUID-style references
- **Smart detection** — threshold-based response similarity, ignores identical bodies, handles 401/403/404 correctly
- **Authentication support** — custom headers (`Authorization`, `X-API-Key`, etc.) and cookie strings
- **Exploit mode** — after detection, enumerates IDs 1–50 and dumps accessible objects
- **Auto-save results** — findings written to timestamped JSON files in `output/`
- **Multi-target** — scan a single URL or a list file
- **Configurable threshold** — tune sensitivity of response length comparison

---

## Install

```bash
git clone https://github.com/youruser/idorscanner
cd idorscanner
pip install -r requirements.txt
```

**Requirements:** Python 3.10+

---

## Usage

```
python3 main.py [flags]

Flags:
  -u, --url URL          Single target URL
  -l, --list FILE        File containing one URL per line
  -H, --header HEADER    Custom request header (repeatable)
  -c, --cookies STRING   Cookie string
  --exploit              Enumerate IDs 1-50 after detection
  -o, --output FILE      Output JSON file (default: auto-generated)
  --threshold FLOAT      Response similarity threshold (default: 0.05)
```

### Single URL

```bash
python3 main.py -u https://api.example.com/users/1
```

### With authentication

```bash
python3 main.py -u https://api.example.com/users/1 \
  -H "Authorization: Bearer eyJhbGci..." \
  -c "session=abc123"
```

### Multiple targets

```bash
python3 main.py -l targets.txt -H "Authorization: Bearer TOKEN"
```

### Exploit mode

```bash
python3 main.py -u https://api.example.com/users/1 --exploit
```

### Custom sensitivity

```bash
# Stricter: only flag if response length differs by less than 2%
python3 main.py -u https://api.example.com/orders/42 --threshold 0.02
```

---

## How It Works

1. Send a **baseline GET** request to the target URL
2. Mutate all detected object references (query params, path segments, JSON fields)
3. Send each mutated request and compare the response to baseline
4. Flag as IDOR if: status matches, body length is within threshold, and body content differs
5. Optionally run **exploit mode** to enumerate a range of IDs

### Detection Logic

A response is flagged as a potential IDOR when all of the following are true:

- Baseline request returned `2xx`
- Mutated request status matches baseline (not `401 / 403 / 404`)
- Response body length is within `--threshold` of baseline length
- Response body is **not identical** to baseline (different object returned)

---

## Mutation Vectors

### Query Parameters

Targets params whose name matches known ID keys (`id`, `user_id`, `order_id`, etc.) or whose value looks like a numeric ID or UUID.

```
GET /api/profile?user_id=1   →   ?user_id=2, ?user_id=3, ...
```

### Path Segments

Detects numeric and UUID segments in the URL path.

```
GET /api/users/1001          →   /api/users/1, /api/users/2, ...
GET /api/items/3fa85f64-...  →   /api/items/00000000-...-0001, ...
```

### JSON Body

Fetches the endpoint, walks the JSON response, and replaces ID-like fields in POST requests.

```json
{ "user_id": 5 }   →   { "user_id": 1 }, { "user_id": 2 }, ...
```

---

## Output

### Console

```
============================================================
  Target : https://api.example.com/users/1
============================================================
  [+] Baseline: HTTP 200, 842 bytes
  [~] Testing 14 path mutations...
  [IDOR] [PATH] 1 → 2  (https://api.example.com/users/2)
  [IDOR] [PATH] 1 → 3  (https://api.example.com/users/3)

  [!] 2 potential IDOR finding(s) on https://api.example.com/users/1
  [*] Results saved → output/api.example.com_users_1_20250306_143200.json
```

### JSON File (`output/`)

```json
{
  "target": "https://api.example.com/users/1",
  "timestamp": "2025-03-06T14:32:00",
  "findings_count": 2,
  "findings": [
    {
      "type": "PATH",
      "url": "https://api.example.com/users/1",
      "mutated_url": "https://api.example.com/users/2",
      "segment": "path_num",
      "original": "1",
      "payload": "2",
      "status": 200,
      "length": 839
    }
  ]
}
```

---

## Project Structure

```
idorscanner/
├── main.py                 # CLI entry point
├── requirements.txt
│
├── core/
│   ├── scanner.py          # Scan orchestration + exploit mode
│   ├── requester.py        # HTTP client (GET / POST, auth, error handling)
│   └── evaluator.py        # IDOR detection logic + similarity scoring
│
├── mutators/
│   ├── query.py            # Query parameter mutation
│   ├── path.py             # Path segment mutation (numeric + UUID)
│   └── json_body.py        # JSON response body mutation
│
├── utils/
│   ├── helpers.py          # URL normalization, ID shape detection
│   ├── http.py             # Default headers and timeout
│   └── payloads.py         # ID key names and payload lists
│
└── output/                 # Scan results (auto-created)
```

---

## Extending

### Add a new mutation vector

1. Create `mutators/your_vector.py` implementing a `mutate_*(url) -> list[tuple]` function
2. Import and call it in `core/scanner.py` inside `scan()`

### Add new ID key names

Edit `utils/payloads.py` — add entries to `ID_KEYS`.

### Add new payloads

Edit `utils/payloads.py` — add values to `ID_PAYLOADS` or `UUID_PAYLOADS`.

---

## Roadmap

- [ ] Header-based IDOR (`X-User-ID`, `X-Account-ID`)
- [ ] GraphQL IDOR detection
- [ ] HTML report generation
- [ ] Rate limiting / delay between requests
- [ ] Burp Suite / mitmproxy integration
- [ ] Cookie-based session switching (user A vs user B)

---

## Legal Disclaimer

> ⚠️ This tool is intended **for authorized security testing only**.
> Do not use against systems you do not own or have explicit written permission to test.
> Unauthorized use is illegal and unethical.

---

## License

MIT
