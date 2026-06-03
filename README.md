# ISS Labs Repository

## 📚 Overview
This folder contains the **Information System Security (ISS)** laboratory exercises for the 6th semester.  Each sub‑directory (`Lab1` – `Lab9`) holds packet captures, PDFs, and assignment files that accompany the corresponding weekly lab sessions.  The material is designed for hands‑on learning with **Wireshark**, **tcpdump**, and other network‑analysis tools.

---

## 📑 Table of Contents
- [Lab 1 – Basic Capture](#lab1)
- [Lab 2 – HTTP/HTTPS Session Analysis](#lab2)
- [Lab 3 – DNS & HTTP Traffic](#lab3)
- [Lab 4 – Assignment & Capture Files](#lab4)
- [Lab 5 – Packet‑Analysis Exercises](#lab5)
- [Lab 6 – Traffic‑Analysis Exercise](#lab6)
- [Lab 7 – *(content pending)*](#lab7)
- [Lab 8 – *(content pending)*](#lab8)
- [Lab 9 – *(content pending)*](#lab9)
- [Wireshark 100‑Quiz](#quiz)

---

## 🧪 Lab Details

### <a id="lab1"></a>Lab 1 – Basic Capture
| File | Size | Description |
|------|------|-------------|
| `Lab1.pcapng` | 8.4 MB | A simple packet capture demonstrating Ethernet frames, IP headers and basic TCP/UDP traffic. |

**Goal:** Load the file in Wireshark and practice filtering by protocol (`tcp`, `udp`, `ip`).

---

### <a id="lab2"></a>Lab 2 – HTTP/HTTPS Session Analysis
| File | Size | Description |
|------|------|-------------|
| `2023BCS_001_Lab2.pdf` | 603 KB | Lab hand‑out with objectives and questions. |
| `HTTPS_session.pcapng` | 3.4 MB | Capture of an HTTPS session (TLS handshake, encrypted payload). |
| `HTTP_session.pcapng` | 2.0 MB | Capture of a plain‑text HTTP session (GET/POST requests). |
| `Q3.pcapng` | 169 KB | Small excerpt for a focused exercise (e.g., TCP retransmission). |

**Goal:** Compare clear‑text HTTP traffic with encrypted HTTPS traffic, identify TLS handshake messages, and extract HTTP headers.

---

### <a id="lab3"></a>Lab 3 – DNS & HTTP Traffic
| File | Size | Description |
|------|------|-------------|
| `2023BCS_001_Lab3.pdf` | 1.24 MB | Lab instructions and analysis questions. |
| `Assignment - 3.pdf` | 45 KB | Additional assignment sheet. |
| `dns_q2.pcapng` | 44 MB | DNS query/response capture with multiple record types. |
| `first_http.pcapng` | 9.6 MB | First HTTP request/response pair for the DNS‑resolved host. |

**Goal:** Follow DNS resolution, correlate it with subsequent HTTP traffic, and practice DNS‑name filtering.

---

### <a id="lab4"></a>Lab 4 – Assignment & Capture Files
| File | Size | Description |
|------|------|-------------|
| `Assignment - 4.pdf` | 78 KB | Lab‑4 assignment brief. |
| `capture.pcap` | 4.8 KB | Tiny capture used for a quick protocol‑identification exercise. |
| `q2.pcapng` | 615 KB | More extensive capture for packet‑level inspection. |

**Goal:** Identify application‑layer protocols, extract HTTP objects, and answer the assignment questions.

---

### <a id="lab5"></a>Lab 5 – Packet‑Analysis Exercises
| File | Size | Description |
|------|------|-------------|
| `q1.pcapng` | 158 KB | Exercise 1 – basic IPv4/IPv6 packet inspection. |
| `q2.pcapng` | 6.2 MB | Exercise 2 – TCP stream reconstruction. |
| `q3.pcapng` | 693 KB | Exercise 3 – UDP and DNS analysis. |

**Goal:** Perform multi‑step analyses (filtering, follow‑TCP‑stream, DNS query extraction).

---

### <a id="lab6"></a>Lab 6 – Traffic‑Analysis Exercise
| File | Size | Description |
|------|------|-------------|
| `2015-03-31-traffic-analysis-exercise.pcap` | 2.7 MB | Real‑world traffic capture (mixed protocols). |
| `2023BCS_001_Lab6.pdf` | 1.05 MB | Lab instructions and reporting template. |

**Goal:** Apply advanced Wireshark filters, generate statistical reports, and answer scenario‑based questions.

---

### <a id="lab7"></a>Lab 7 – *(content pending)*
*Directory present but files not yet catalogued.*

---

### <a id="lab8"></a>Lab 8 – *(content pending)*
*Directory present but files not yet catalogued.*

---

### <a id="lab9"></a>Lab 9 – *(content pending)*
*Directory present but files not yet catalogued.*

---

## 📋 Wireshark 100‑Quiz
The file **`Wireshark_100_Quiz.md`** in the root of this folder contains a 100‑question quiz covering the concepts practiced across all labs.  Use it to self‑assess your mastery of packet‑analysis fundamentals.

---

## 🚀 Getting Started
1. **Install Wireshark** – download from https://www.wireshark.org.
2. Open any `.pcap`/`.pcapng` file with *File → Open*.
3. Use the built‑in filter bar (e.g., `http`, `dns`, `tcp.port==443`).
4. Refer to the corresponding PDF for lab‑specific tasks and answer sheets.

---

## 🎓 Academic Use
These labs are intended for the **B.Tech – Information System Security** course (semester 6).  They may be adapted for other networking or security curricula, provided appropriate credit is given.

---

*Last updated: 2026‑06‑03*
