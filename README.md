## flashscan

A fast, lightweight, multithreaded TCP port scanner written in C, supporting both TCP Connect and raw-socket SYN scanning with basic service identification.
> Originally built in 2018; rewritten in 2026 with multithreading and SYN scan support.
## Features

- Concurrent TCP Connect scanning (POSIX threads)
- Raw-socket SYN scanning on Linux (requires root)
- Port ranges and comma-separated lists (`1-1000,3389,8080`)
- Basic port-based service identification (SSH, HTTP, RDP, SMB, databases, etc.)
- Randomized port order to reduce scan predictability
- CSV output to file
- Configurable thread count and timeout

## Build

```bash
gcc -O2 -Wall -pthread flashscan.c -o flashscan
```

Linux is required for SYN scan support (uses raw sockets and `netinet/ip.h` / `netinet/tcp.h`). TCP Connect scanning works on any POSIX system.

## Usage

```
./flashscan -t <target> -p <ports> [options]

Options:
  -t <target>     IP or hostname (required)
  -p <ports>      Ports, e.g. 80,443,1-1000 (required)
  -T <threads>    Number of threads (default: 100)
  -w <ms>         Timeout in milliseconds (default: 800)
  -S              Enable SYN scan (requires root)
  -o <file>       Save results to CSV file
  -h              Show help
```

### Examples

```bash
# TCP Connect scan with service detection
./flashscan -t 192.168.1.10 -p 1-1000

# Save results to a file
./flashscan -t 192.168.1.10 -p 1-1000 -o results.txt

# SYN scan (requires root)
sudo ./flashscan -t 192.168.1.10 -p 1-1000 -S

# SYN scan with custom thread count, timeout, and output file
sudo ./flashscan -t 192.168.1.10 -p 1-1000 -S -T 50 -w 1000 -o syn_results.txt
```

## Example Output

```
[*] Target   : 192.168.1.10 (192.168.1.10)
[*] Ports    : 1000
[*] Threads  : 100
[*] Timeout  : 800 ms
[*] Scan     : TCP Connect

[OPEN] 192.168.1.10:22   SSH                TCP Connect
[OPEN] 192.168.1.10:80   HTTP               TCP Connect
[OPEN] 192.168.1.10:443  HTTPS              TCP Connect

[+] Scan finished in 2.14 seconds
[+] Open ports: 3
```

## How It Works

- **TCP Connect scan**: non-blocking `connect()` per port, multiplexed with `select()` across a thread pool; a successful connect (or an `SO_ERROR`-free writable socket) marks the port open.
- **SYN scan**: crafts raw IP/TCP packets with a manually computed checksum, sends a SYN to each target port, and listens for SYN-ACK (open) or RST (closed) responses on a raw receive socket. Requires `CAP_NET_RAW` (root).
- Service identification is a static port-to-name lookup table, not protocol-level fingerprinting — treat it as a hint, not ground truth.

## Limitations

- IPv4 only
- SYN scan is Linux-only (raw sockets); other platforms fall back to TCP Connect
- Service detection is port-number-based only, not banner/protocol fingerprinting
- No built-in rate limiting beyond thread count and timeout — tune `-T`/`-w` to avoid overwhelming the target or triggering IDS/IPS

## Security Considerations — Authorized Use Only

This tool sends unsolicited TCP connection attempts and, in SYN mode, crafts raw packets. Use it **only** against hosts and networks you own or are explicitly authorized to test under a signed scope of work. Unauthorized port scanning may be restricted or illegal in your jurisdiction, and SYN scanning in particular is likely to trigger IDS/IPS and firewall alerting.

## License

MIT
