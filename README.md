# Multi-Threaded Packet Inspection Engine
### A C++ Network Observability & Firewall Demonstration using Raw Sockets

> A Linux-native, multi-threaded packet capture engine that intercepts raw Ethernet frames, parses IP headers, and enforces configurable drop rules — demonstrating how real firewalls inspect traffic at the packet level.

---

## Architecture Diagram

![Packet Processor](./images/packet_processor.png)

---

## Table of Contents

- [What This Project Does](#what-this-project-does)
- [How It Works](#how-it-works)
  - [Raw Sockets](#1-raw-sockets)
  - [The Packet Queue](#2-the-packet-queue)
  - [Worker Thread Pool](#3-the-worker-thread-pool)
  - [Blacklist Enforcement](#4-blacklist-enforcement)
- [Technical Stack](#technical-stack)
- [Getting Started](#getting-started)
  - [Prerequisites](#prerequisites)
  - [Compiling](#compiling)
  - [Running](#running)
- [Sample Output](#sample-output)
- [Code Structure](#code-structure)
- [Important Limitations](#important-limitations)
- [Extending This Project](#extending-this-project)

---

## What This Project Does

This engine opens a **raw socket** on Linux, which gives it access to every Ethernet frame arriving at the network interface — not just traffic addressed to this machine. It then:

1. Continuously reads incoming packets on the main thread
2. Pushes each packet into a thread-safe shared queue
3. Distributes processing across a pool of worker threads (one per CPU core)
4. For each packet: parses the Ethernet and IP headers, extracts the source IP address
5. Checks the source IP against a configurable blacklist
6. Logs either a `FIREWALL DROP` or an allowed traffic event

This is the same fundamental pipeline used by production packet inspection systems — just without the kernel-level drop integration.

---

## How It Works

### 1. Raw Sockets

```cpp
int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
```

A normal socket only receives packets addressed to your program. `AF_PACKET` with `SOCK_RAW` tells the OS to hand over **every frame on the wire** — ARP, IP, everything. This requires `root` / `sudo` because unrestricted packet access is a privilege.

`ETH_P_ALL` means "capture all protocol types." `htons()` converts the value to network byte order (big-endian), which is what the network stack expects.

---

### 2. The Packet Queue

```cpp
std::queue<Packet> packet_queue;
std::mutex queue_mutex;
std::condition_variable queue_cv;
```

The main thread reads packets as fast as it can and drops them into this shared queue. Three things protect it:

| Component | Role |
|---|---|
| `std::queue` | The actual FIFO buffer of captured packets |
| `std::mutex` | A lock — only one thread can touch the queue at a time |
| `std::condition_variable` | Wakes sleeping worker threads when a new packet arrives |

Without the mutex, two workers could read the same packet simultaneously — a classic race condition.

---

### 3. The Worker Thread Pool

```cpp
const int num_workers = std::thread::hardware_concurrency();
```

The program spawns one worker thread per logical CPU core. Each worker:

1. Sleeps (waiting on the condition variable)
2. Wakes up when a packet is available
3. Pops the packet from the queue
4. Parses the Ethernet header (`struct ethhdr`) then the IP header (`struct iphdr`)
5. Converts the binary source address to a human-readable string using `inet_ntop()`
6. Checks against the blacklist and logs the result

This producer-consumer pattern means the main thread is never blocked by processing — it just keeps capturing.

---

### 4. Blacklist Enforcement

```cpp
std::unordered_set<std::string> blacklist;
```

IPs are stored in a hash set for O(1) lookup — it doesn't slow down no matter how many rules you add. At startup, you pass a source IP as a command-line argument:

```bash
sudo ./firewall 192.168.1.100
```

Any packet with that source IP triggers the drop log. You can extend this to load rules from a file at startup.

---

## Technical Stack

| Component | Technology |
|---|---|
| **Language** | C++17 |
| **Threading** | `std::thread`, `std::mutex`, `std::condition_variable` (POSIX pthreads under the hood) |
| **Packet Capture** | Linux raw sockets (`AF_PACKET`, `SOCK_RAW`) |
| **Header Parsing** | `<net/ethernet.h>`, `<netinet/ip.h>` (standard Linux kernel headers) |
| **IP String Conversion** | `inet_ntop()` from `<arpa/inet.h>` |
| **Build** | `g++` / `clang++` with `-lpthread` |
| **OS** | Linux only (Ubuntu 22.04 recommended) |

---

## Getting Started

### Prerequisites

- **Linux** — Ubuntu 22.04 LTS, Debian, or WSL2 with a native Linux kernel
  *(macOS and Windows are not supported — raw sockets behave differently or require special permissions)*
- **g++ compiler** with C++17 support
- **Root / sudo access** — required for raw socket creation

```bash
# Check your compiler version
g++ --version
# Should show g++ 9.0 or higher

# Install if missing
sudo apt update && sudo apt install -y g++ build-essential
```

---

### Compiling

Save the source as `main.cpp`, then:

```bash
g++ -std=c++17 -O2 -o firewall main.cpp -lpthread
```

| Flag | Meaning |
|---|---|
| `-std=c++17` | Enable C++17 features (`std::thread`, move semantics, etc.) |
| `-O2` | Compiler optimization (faster at runtime) |
| `-o firewall` | Name the output binary `firewall` |
| `-lpthread` | Link the POSIX threads library |

You should see a `firewall` binary appear in the current directory with no errors.

---

### Running

**Monitor all traffic (no rules):**
```bash
sudo ./firewall
```

**Block all packets from a specific IP:**
```bash
sudo ./firewall 192.168.1.100
```

**Block a public IP (e.g. for testing with curl):**
```bash
# In terminal 1 — start the engine, block Google DNS
sudo ./firewall 8.8.8.8

# In terminal 2 — generate some traffic
curl https://google.com
ping 8.8.8.8
```

**Stop the engine:**
```bash
Ctrl+C
```

---

## Sample Output

```
Firewall Rule Added: Dropping all traffic from 192.168.1.100
Engine started on 8 cores.
[Worker 3] Allowed IP: 192.168.1.1
[Worker 1] Allowed IP: 192.168.0.50
[Worker 0] !!! FIREWALL DROP !!! Blocked source: 192.168.1.100
[Worker 2] Allowed IP: 10.0.0.5
[Worker 0] !!! FIREWALL DROP !!! Blocked source: 192.168.1.100
```

The worker ID (e.g. `[Worker 3]`) tells you which CPU core processed that packet — useful for observing how load distributes across threads.

The "Allowed IP" log only prints when `packet.size % 5 == 0` — this is intentional throttling to avoid flooding the terminal with every single packet, since a busy network can produce thousands per second.

---

## Code Structure

```
firewall/
├── main.cpp          # Everything: socket setup, queue, worker threads, blacklist
└── README.md         # This file
```

The project is intentionally single-file to keep it readable. For a production system you'd split this into:

```
firewall/
├── src/
│   ├── capture.cpp   # Raw socket setup and packet reading
│   ├── queue.cpp     # Thread-safe packet queue
│   ├── worker.cpp    # Worker thread logic and header parsing
│   └── rules.cpp     # Blacklist loading, matching, rule management
├── include/
│   └── packet.h      # Shared structs (Packet, etc.)
└── main.cpp          # Entry point only
```

---

## Important Limitations

### This does not actually block packets

The `FIREWALL DROP` message is logged, but the packet **still gets delivered to its destination**. This engine operates in **userspace** — by the time your code sees a packet, the kernel has already processed it.

To truly drop packets at the network level, you need kernel-space tools:

```bash
# Block an IP with iptables (actually drops packets)
sudo iptables -A INPUT -s 192.168.1.100 -j DROP

# Or with the modern nftables
sudo nft add rule inet filter input ip saddr 192.168.1.100 drop
```

Think of this project as demonstrating the **detection and classification logic** of a firewall — not the enforcement mechanism.

### The blacklist is not thread-safe for writes

`std::unordered_set` is read-only after startup in this code, which is safe. If you add a feature to update rules at runtime (e.g. via a signal or config reload), you'll need to protect the blacklist with its own `std::shared_mutex` to allow concurrent reads but exclusive writes.

### No IPv6 support

The parser checks `ntohs(eth->h_proto) == ETH_P_IP` — this is IPv4 only. IPv6 frames (protocol `ETH_P_IPV6`) are silently ignored. Extending this requires adding a branch for `struct ip6_hdr` from `<netinet/ip6.h>`.

---

## Extending This Project

Some natural next steps for learning:

| Feature | What to learn |
|---|---|
| Load blacklist from a file | `std::ifstream`, parsing, runtime rule updates |
| Block by destination port | Parse `struct tcphdr` / `struct udphdr` after the IP header |
| IPv6 support | `struct ip6_hdr`, `inet_ntop()` with `AF_INET6` |
| Actual packet dropping | `libnetfilter_queue` — hook into the kernel's netfilter subsystem |
| Write packets to a `.pcap` file | `libpcap` API, pcap file format |
| Count packets per source IP | `std::unordered_map<std::string, uint64_t>` with rate limiting |
| REST API to add/remove rules | Add a second thread running a simple HTTP server (`cpp-httplib`) |

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

*Concepts demonstrated: raw sockets · producer-consumer threading · mutex synchronization · condition variables · Ethernet/IP header parsing · O(1) hash set lookups*