# Port Scraper (`portscraper.py`)

Simple TCP port scanner written in Python.

Use this only on systems you own or have explicit permission to test.

## Requirements

- Python 3.9+
- Works with `python3` (recommended command)

## File

- Script: `portscraper.py`

## Basic Usage

```bash
python3 portscraper.py <target>
```

Example:

```bash
python3 portscraper.py 127.0.0.1
```

Default behavior:

- Scans ports `1-1024`
- Uses timeout `0.5` seconds
- Uses `200` worker threads
- Prints text summary

## Options

- `-p, --ports` Port list/range
  - Examples: `22,80,443` or `1-1024`
- `-t, --timeout` Socket timeout in seconds
- `-w, --workers` Number of concurrent workers
- `--banner` Try to read service banners from open ports
- `--json` Output JSON instead of text

## Examples

Scan a few common ports:

```bash
python3 portscraper.py scanme.nmap.org -p 22,80,443
```

Scan full range with higher concurrency:

```bash
python3 portscraper.py 192.168.1.10 -p 1-65535 -w 500
```

Scan and output JSON:

```bash
python3 portscraper.py 127.0.0.1 -p 22,80 --json
```

Scan with banner grabbing:

```bash
python3 portscraper.py 127.0.0.1 -p 21,22,25,80 --banner
```

## Output

Text mode:

- Shows total scanned ports, elapsed time, open count, and closed/filtered count
- Lists open ports
- Includes banner text when `--banner` is enabled and data is returned

JSON mode:

- Includes target, duration, and per-port result objects
- Each result contains:
  - `host`
  - `ip`
  - `port`
  - `open`
  - `banner`

## Troubleshooting

- `command not found: python`
  - Use `python3` instead.
- `Could not resolve target: ...`
  - Hostname/DNS resolution failed. Check target spelling/network.
- `Port out of range`
  - Valid TCP ports are `1` to `65535`.

## Legal and Safety

Port scanning can be illegal or violate policy without authorization. Always get permission before scanning any host or network.
