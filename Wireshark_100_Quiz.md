# Wireshark Advanced MCQ Quiz (100 Questions)

This quiz covers advanced Wireshark usage, protocol analysis, and network security forensics.

---

## Section 1: Filters and Advanced Interface Features

### Q1: Which display filter will show only the packets where the TCP window size is less than 1024 bytes and the 'Don't Fragment' bit is set in the IP header?
- A) `tcp.window_size < 1024 && ip.flags.df == 1`
- B) `tcp.window_size_value < 1024 and ip.df == 1`
- C) `tcp.window_size < 1024 || ip.flags.df == 1`
- D) `tcp.analysis.window_update and ip.flags.df == 1`

**Answer**: A

**Term Explanations**:
- **tcp.window_size**: The calculated window size field in the TCP header.
- **ip.flags.df**: The "Don't Fragment" flag in the IP header used to prevent fragmentation during routing.
- **&&**: Boolean AND operator.

**Reasoning**:
- **Correct**: Option A uses the correct Wireshark syntax for both the window size and the IP DF flag.
- **Incorrect**: Option B uses `tcp.window_size_value` (not standard for simple size checks) and incorrect flag syntax. Option C uses OR (`||`). Option D uses `tcp.analysis.window_update` which is a meta-analysis field, not the size itself.

---

### Q2: You are investigating a slow network. Which "Expert Information" severity level indicates a potential protocol violation or a serious error that should be addressed immediately?
- A) Chat
- B) Note
- C) Warning
- D) Error

**Answer**: D

**Term Explanations**:
- **Chat**: Standard information about normal workflows.
- **Note**: Noteworthy packet events (e.g., HTTP 404).
- **Warning**: Unusual events that might indicate issues (e.g., TCP Retransmission).
- **Error**: High-priority issues like malformed packets or protocol failures.

**Reasoning**:
- **Correct**: "Error" is the highest severity level in Wireshark's Expert Info, indicating critical failures.
- **Incorrect**: Others are lower priority levels for informational or minor anomalies.

---

### Q3: What is the primary difference between a "Capture Filter" and a "Display Filter"?
- A) Capture filters use BPF syntax; Display filters use Wireshark-specific syntax.
- B) Display filters are faster because they drop packets at the NIC level.
- C) Capture filters can be changed while the capture is running.
- D) There is no difference; they are interchangeable.

**Answer**: A

**Term Explanations**:
- **BPF**: Berkeley Packet Filter, a low-level syntax used by libpcap/WinPcap.
- **NIC**: Network Interface Card.

**Reasoning**:
- **Correct**: Capture filters use BPF (e.g., `host 192.168.1.1`) and are applied before packets are saved. Display filters use Wireshark syntax (e.g., `ip.addr == 192.168.1.1`) and are applied to the viewed data.
- **Incorrect**: B is wrong (Capture filters drop packets at the NIC/Kernel level). C is wrong (Capture filters are set before starting).

---

### Q4: You want to filter for all traffic that contains the string "password" regardless of where it appears in the packet. Which filter is most appropriate?
- A) `frame contains "password"`
- B) `tcp contains "password"`
- C) `http.authbasic contains "password"`
- D) `ip.addr contains "password"`

**Answer**: A

**Term Explanations**:
- **frame**: The entire packet including all headers and payload.
- **contains**: An operator that searches for a string or byte sequence.

**Reasoning**:
- **Correct**: `frame contains "password"` searches the entire frame. This is the broadest filter.
- **Incorrect**: B only searches TCP segments. C only searches basic auth headers. D is invalid because IP addresses are numeric and don't contain strings.

---

### Q5: In the "IO Graphs" tool, what does the 'Y-axis' usually represent by default?
- A) Latency in milliseconds.
- B) Packet count or Bits per second.
- C) TCP Sequence Number.
- D) TTL value.

**Answer**: B

**Term Explanations**:
- **IO Graph**: A tool to visualize traffic throughput over time.
- **Y-axis**: The vertical axis.

**Reasoning**:
- **Correct**: By default, IO graphs show the volume of traffic (packets, bytes, or bits).
- **Incorrect**: Latency, sequence numbers, and TTL are specific metrics that must be manually selected or viewed in other graphs (like Flow Graphs).

---

## Section 2: TCP/UDP & Flow Analysis

### Q6: A packet is marked with 'TCP Dup ACK'. What does this most likely signify in a high-speed network?
- A) The sender is sending too fast.
- B) A packet was lost, and the receiver is requesting it again.
- C) The connection is being terminated.
- D) The handshake failed.

**Answer**: B

**Term Explanations**:
- **Dup ACK**: Duplicate Acknowledgment.
- **Fast Retransmit**: A mechanism triggered by 3 duplicate ACKs.

**Reasoning**:
- **Correct**: When a receiver gets an out-of-order packet (missing the expected sequence), it sends a duplicate ACK for the last received in-order byte.
- **Incorrect**: A implies congestion (which might cause loss, but Dup ACK is the symptom of loss). C and D involve FIN/RST or SYN packets, not Dup ACKs.

---

### Q7: If you see a 'TCP ZeroWindow' advertisement from a host, what should you conclude?
- A) The host has been disconnected.
- B) The host's CPU is at 100%.
- C) The host's receive buffer is full; the sender must stop sending.
- D) The host is performing a window scaling attack.

**Answer**: C

**Term Explanations**:
- **ZeroWindow**: A flow control mechanism where the receiver sets the window size to 0.
- **Flow Control**: Managing data rate between sender and receiver.

**Reasoning**:
- **Correct**: A ZeroWindow tells the sender that the receiver's application is not consuming data fast enough, and the buffer is full.
- **Incorrect**: While high CPU might cause this, it's not the direct technical conclusion from the packet. It's not a "scaling attack."

---

### Q8: During a TCP handshake, which flag combination is mathematically impossible/invalid in a legitimate connection?
- A) SYN/ACK
- B) FIN/PSH
- C) SYN/FIN
- D) PSH/ACK

**Answer**: C

**Term Explanations**:
- **SYN**: Synchronize (start connection).
- **FIN**: Finish (end connection).
- **PSH**: Push (send data immediately to app).

**Reasoning**:
- **Correct**: A packet cannot simultaneously request to open (SYN) and close (FIN) a connection. This is often used in "Nmap Xmas" scans to probe firewalls.
- **Incorrect**: SYN/ACK is the second step of the handshake. FIN/PSH is rare but technically possible in some stacks when closing. PSH/ACK is common in data transfer.

---

### Q9: What is the purpose of 'SACK' (Selective Acknowledgment) in TCP?
- A) To acknowledge every single bit received.
- B) To allow the receiver to inform the sender about multiple blocks of missing data.
- C) To encrypt the acknowledgment field.
- D) To speed up the 3-way handshake.

**Answer**: B

**Term Explanations**:
- **SACK**: An extension allowing non-contiguous blocks of data to be acknowledged.

**Reasoning**:
- **Correct**: SACK helps the sender retransmit only the missing packets rather than everything from the first loss point.
- **Incorrect**: It doesn't encrypt anything, and it's used during data transfer, not just the handshake.

---

### Q10: In a UDP stream, how does Wireshark "Follow UDP Stream"?
- A) By matching Sequence and Acknowledgment numbers.
- B) By identifying the 3-way handshake.
- C) By using the pair of IP addresses and Port numbers.
- D) By looking for the 'UDP Finish' flag.

**Answer**: C

**Term Explanations**:
- **Stream**: A logical conversation between two endpoints.
- **Port numbers**: 16-bit values used to identify applications.

**Reasoning**:
- **Correct**: Since UDP is connectionless and has no sequence numbers or flags, Wireshark groups packets solely based on the Source/Destination IP and Port 4-tuple.
- **Incorrect**: UDP has no handshakes or "Finish" flags (D). Sequence numbers (A) are a TCP feature.

---

### Q11: Which TCP flag is used to force the immediate delivery of data to the receiving application without waiting for the buffer to fill?
- A) SYN
- B) PSH
- C) URG
- D) RST

**Answer**: B

**Term Explanations**:
- **PSH (Push)**: Tells the receiver's TCP stack to send all buffered data to the application layer immediately.
- **URG (Urgent)**: Indicates that some data within the segment is urgent.

**Reasoning**:
- **Correct**: The PSH flag is specifically designed for this purpose, often seen in interactive applications like SSH or Telnet.
- **Incorrect**: SYN is for connection establishment. URG is for urgent data marking. RST is for connection termination.

---

### Q12: You see a 'TCP Retransmission' packet. The 'Time' column shows a delta of 0.2 seconds from the original packet. What does this suggest about the RTO?
- A) The RTO is adaptive and currently around 200ms.
- B) The network is congested.
- C) The window size is too small.
- D) The RTO is fixed at 1 second.

**Answer**: A

**Term Explanations**:
- **RTO (Retransmission Timeout)**: The time a sender waits for an ACK before assuming the packet is lost.
- **Delta time**: Time difference between two packets.

**Reasoning**:
- **Correct**: TCP stacks calculate RTO based on Round Trip Time (RTT). If a retransmission occurs after 200ms, it implies the RTO algorithm determined that as the threshold.
- **Incorrect**: Network congestion might cause the loss, but the time value itself tells us about the RTO setting.

---

### Q13: In Wireshark, how can you differentiate between a 'Physical' packet size and the 'Data' payload size?
- A) Compare 'Frame Length' with 'TCP Segment Len'.
- B) Physical size is always 1500 bytes.
- C) There is no difference in Wireshark.
- D) Subtract the IP header size from the Ethernet header.

**Answer**: A

**Term Explanations**:
- **Frame Length**: The total size of the packet captured (including Ethernet, IP, TCP headers).
- **TCP Segment Len**: The size of the actual payload being carried by TCP.

**Reasoning**:
- **Correct**: Frame length includes all protocol overhead. Segment length is just the application data.
- **Incorrect**: 1500 is the standard MTU but not always the physical size.

---

### Q14: Which protocol is responsible for resolving a known IP address to an unknown MAC address?
- A) DNS
- B) ARP
- C) RARP
- D) ICMP

**Answer**: B

**Term Explanations**:
- **ARP (Address Resolution Protocol)**: Maps IP (Layer 3) to MAC (Layer 2).
- **DNS**: Maps Names to IPs.

**Reasoning**:
- **Correct**: ARP is the fundamental protocol for Layer 2 delivery on Ethernet/Wi-Fi networks.
- **Incorrect**: RARP does the opposite. DNS is for names. ICMP is for control messages.

---

### Q15: If an IP packet has a TTL (Time To Live) of 1, what happens when it reaches the next router?
- A) It is forwarded to the destination.
- B) It is dropped, and an 'ICMP Time Exceeded' message is sent back.
- C) The TTL is reset to 255.
- D) It is fragmented.

**Answer**: B

**Term Explanations**:
- **TTL**: A counter decremented by each router.
- **ICMP Time Exceeded**: Protocol message used to notify the sender of a packet drop due to expired TTL.

**Reasoning**:
- **Correct**: Routers decrement TTL. If it reaches 0 (or is 1 upon arrival and would become 0), the packet is dropped to prevent infinite loops.
- **Incorrect**: Other options violate the purpose of TTL.

---

### Q16: What does the 'Don't Fragment' (DF) flag in the IP header signify?
- A) The packet should never be split into smaller pieces.
- B) The packet is already a fragment.
- C) The receiver should not reassemble the packet.
- D) Encryption is enabled.

**Answer**: A

**Term Explanations**:
- **Fragmentation**: Splitting a large packet into smaller ones to fit an MTU.
- **MTU (Maximum Transmission Unit)**: Maximum frame size allowed on a link.

**Reasoning**:
- **Correct**: The DF flag is often used in Path MTU Discovery to find the largest packet size that can traverse a path without fragmentation.
- **Incorrect**: Fragment bits (MF) indicate if a packet is a fragment or if more follow.

---

### Q17: In a packet capture, you see several 'ICMP Destination Unreachable (Port Unreachable)' messages from a server. What is the most likely cause?
- A) The server is down.
- B) A client is performing a UDP port scan.
- C) The firewall is blocking ICMP.
- D) The TCP handshake was rejected.

**Answer**: B

**Term Explanations**:
- **Port Unreachable**: Error sent when a UDP packet arrives at a port with no listening application.

**Reasoning**:
- **Correct**: Unlike TCP (which sends RST), UDP sends an ICMP error when a port is closed. Frequent "Port Unreachable" messages often indicate scanning.
- **Incorrect**: Server down would result in no response. Firewall blocking ICMP would mean you wouldn't see the messages. TCP uses RST, not ICMP Port Unreachable.

---

### Q18: Which filter would you use to find all HTTP traffic using the GET method?
- A) `http.method == "GET"`
- B) `http.request.method == "GET"`
- C) `tcp.port == 80`
- D) `http contains "GET"`

**Answer**: B

**Term Explanations**:
- **http.request.method**: The specific field in an HTTP request header.

**Reasoning**:
- **Correct**: Option B is the specific field for request methods.
- **Incorrect**: Option A is often a common mistake (synonym but B is more standard in newer versions). C only filters port 80 but doesn't guarantee HTTP or the GET method. D might match "GET" inside the payload of a POST request.

---

### Q19: What is the significance of the 'Window Scaling' factor found in the SYN packet?
- A) It multiplies the 16-bit Window Size field to allow for larger buffers.
- B) It determines the speed of the interface.
- C) It is an encryption key for the window size.
- D) It tells the sender to wait longer for ACKs.

**Answer**: A

**Term Explanations**:
- **Window Size**: Traditionally a 16-bit field (max 64KB).
- **Scaling**: A shift count that effectively increases the window size up to 1GB.

**Reasoning**:
- **Correct**: Modern networks need larger windows than 64KB for high throughput. Scaling shifts the bits to the left.
- **Incorrect**: Scaling is only about the buffer size, not speed or encryption.

---

### Q20: You see an 'Ethernet II' frame. What is the standard Minimum size of an Ethernet frame on the wire (including CRC, excluding Preamble)?
- A) 20 bytes
- B) 46 bytes
- C) 64 bytes
- D) 1500 bytes

**Answer**: C

**Term Explanations**:
- **CRC (Cyclic Redundancy Check)**: Error-detecting code.
- **Minimum Frame Size**: Required for collision detection in CSMA/CD.

**Reasoning**:
- **Correct**: Ethernet frames must be at least 64 bytes long. If the data is too small, padding is added.
- **Incorrect**: 46 bytes is the minimum *payload* size. 1500 is the max payload (MTU).

---

## Section 3: HTTP/HTTPS & Security

### Q21: To decrypt HTTPS traffic in Wireshark, what is typically required if the session uses RSA key exchange?
- A) The User's login password.
- B) The Server's Private Key.
- C) A capture of the TLS handshake.
- D) Both B and C.

**Answer**: D

**Term Explanations**:
- **RSA**: An asymmetric encryption algorithm used for key exchange.
- **Private Key**: A secret file on the server.

**Reasoning**:
- **Correct**: To decrypt RSA-based TLS, Wireshark needs the server's private key to uncover the pre-master secret, and it must have captured the handshake to see the random values.
- **Incorrect**: Without the handshake, the keys cannot be derived. Login passwords are irrelevant to the transport layer encryption.

---

### Q22: What happens if a TLS session uses 'Diffie-Hellman' (DHE/ECDHE) forward secrecy?
- A) It can be decrypted using the server's private key alone.
- B) A 'Key Log File' (Pre-Master Secret) is required for decryption.
- C) It cannot be decrypted under any circumstances.
- D) Wireshark decrypts it automatically using built-in certificates.

**Answer**: B

**Term Explanations**:
- **Forward Secrecy**: A property where the compromise of long-term keys does not compromise past session keys.
- **Key Log File**: A file (SSLKEYLOGFILE) generated by browsers like Chrome/Firefox.

**Reasoning**:
- **Correct**: In DH key exchange, the private key of the server is NOT used to encrypt the session key directly. Therefore, a private key is useless for post-capture decryption. You need the per-session secrets from the browser's memory.
- **Incorrect**: Private key alone (A) doesn't work for PFS. Decryption is possible (B) but not automatic (D).

---

### Q23: An HTTP 302 status code in a capture indicates:
- A) The request was successful.
- B) A permanent redirect.
- C) A temporary redirect.
- D) A server error.

**Answer**: C

**Term Explanations**:
- **HTTP 302**: Found/Moved Temporarily.
- **HTTP 301**: Moved Permanently.

**Reasoning**:
- **Correct**: 302 tells the browser the resource is at a different URL temporarily.
- **Incorrect**: 200 is success. 301 is permanent. 5xx are server errors.

---

### Q24: You see a 'DNS Query' for `A` record. What is the client looking for?
- A) The IPv4 address of a hostname.
- B) The Mail server of a domain.
- C) The IPv6 address of a hostname.
- D) The Name Server (NS) records.

**Answer**: A

**Term Explanations**:
- **A Record**: Address record (IPv4).
- **AAAA Record**: Address record (IPv6).
- **MX Record**: Mail Exchange.

**Reasoning**:
- **Correct**: The 'A' record is the most common DNS query for translating names to standard IPv4 addresses.
- **Incorrect**: Other record types are used for IPv6, Mail, etc.

---

### Q25: What is the 'TCP Keep-Alive' packet's characteristic in Wireshark?
- A) It has a large payload.
- B) It contains 1 byte of junk data and an old sequence number.
- C) It has the SYN flag set.
- D) It changes the port number.

**Answer**: B

**Term Explanations**:
- **Keep-Alive**: A feature to check if a dormant connection is still alive.

**Reasoning**:
- **Correct**: To elicit an ACK from the receiver without sending new data, TCP sends a segment with an already-acked sequence number. Wireshark often labels this specifically.
- **Incorrect**: SYN is only for start. Payload is minimal (usually 0 or 1 byte).

---

### Q26: Which of the following is a symptom of a 'SYN Flood' attack in a capture?
- A) Many SYN packets with corresponding SYN/ACKs and ACKs.
- B) Many SYN packets without corresponding SYN/ACKs, often from random IP addresses.
- C) Many FIN packets from a single host.
- D) A single very large DNS response.

**Answer**: B

**Term Explanations**:
- **SYN Flood**: A DoS attack where the attacker sends many SYN requests but never completes the handshake.

**Reasoning**:
- **Correct**: Attackers spoof IPs to exhaust server resources (half-open connections).
- **Incorrect**: A is normal traffic. C is a FIN scan or mass termination. D is DNS amplification.

---

### Q27: You observe a series of TCP packets with the flags FIN, PSH, and URG all set. This is most likely:
- A) A normal encrypted stream.
- B) An 'Xmas Tree' scan.
- C) A database backup.
- D) A streaming video.

**Answer**: B

**Term Explanations**:
- **Xmas Scan**: Named because it has all flags "lit up like a Christmas tree." Used to bypass simple filters.

**Reasoning**:
- **Correct**: This combination is invalid in normal TCP state machines and is a classic reconnaissance technique.
- **Incorrect**: Valid traffic follows strict state transitions.

---

### Q28: What is the 'Delta Time' column in Wireshark (if enabled)?
- A) The time since the very first packet.
- B) The time between the current packet and the previous displayed packet.
- C) The time at which the packet reached the destination.
- D) The estimated RTT of the connection.

**Answer**: B

**Term Explanations**:
- **Delta**: Mathematical term for "change" or "difference."

**Reasoning**:
- **Correct**: Delta time helps visualize inter-packet delay, which is useful for identifying jitter or latency issues.
- **Incorrect**: A is "Seconds since epoch." C is impossible for Wireshark to know exactly. D is a calculated value shown in the TCP analysis.

---

### Q29: In an ARP request packet, what is the 'Target MAC Address' field set to?
- A) The sender's MAC.
- B) All zeros (00:00:00:00:00:00).
- C) All ones (FF:FF:FF:FF:FF:FF).
- D) The router's MAC.

**Answer**: B

**Term Explanations**:
- **Target MAC**: Since the sender doesn't know it yet, it is usually 0.
- **Broadcast MAC**: The destination of the *Ethernet* header (FF:FF:FF:FF:FF:FF).

**Reasoning**:
- **Correct**: In the ARP header itself, the target Hardware Address is unknown, so it's zeroed out.
- **Incorrect**: The *Ethernet destination* is FF... but the *ARP target* is 0.

---

### Q30: What is a 'Gratuitous ARP'?
- A) An ARP request sent by a host to find its own IP (checking for conflicts).
- B) An ARP reply that was not requested.
- C) Both A and B.
- D) A malicious ARP spoofing packet only.

**Answer**: C

**Term Explanations**:
- **Gratuitous**: "Uncalled for" or "voluntary." Used for IP conflict detection or updating neighbor caches.

**Reasoning**:
- **Correct**: It covers both the request for one's own IP and an unsolicited reply to inform others of a MAC change.
- **Incorrect**: While D is a type of "unsolicited reply," it's a specific malicious use of the technique.

---

### Q31: If you see an IP ID field incrementing by 1 in every packet from a host, what can you infer?
- A) The host is using a sequential IP ID implementation.
- B) The host is definitely spoofing its IP.
- C) The host is behind a NAT.
- D) The host is encrypted.

**Answer**: A

**Term Explanations**:
- **IP ID**: A 16-bit field used for fragmentation reassembly.

**Reasoning**:
- **Correct**: Older and some current OS implementations use a global counter for IP ID.
- **Incorrect**: NAT often randomizes these. It's not a sign of spoofing or encryption.

---

### Q32: What does 'Follow TCP Stream' do to the packets?
- A) It applies a filter for the specific port.
- B) It reassembles the data and displays it in a readable (ASCII/Hex) format.
- C) It decrypts the traffic automatically.
- D) It deletes all other packets in the capture.

**Answer**: B

**Term Explanations**:
- **Reassembly**: Putting out-of-order chunks back together for the application layer view.

**Reasoning**:
- **Correct**: It's one of the most useful features for seeing what a user actually downloaded or sent.
- **Incorrect**: It filters, but its primary purpose is the reassembled view. It does not decrypt unless keys are provided separately.

---

### Q33: Which Wireshark feature allows you to see the conversation flow as a diagram with arrows?
- A) IO Graphs
- B) Flow Graph (Statistics -> Flow Graph)
- C) Packet List
- D) Expert Info

**Answer**: B

**Term Explanations**:
- **Flow Graph**: A sequence diagram showing time-based interaction between IPs.

**Reasoning**:
- **Correct**: Useful for visualizing handshakes and complex protocol negotiations.
- **Incorrect**: Packet list is the main grid. IO graphs are for volume.

---

### Q34: What is 'Object Exporting' in Wireshark?
- A) Moving Wireshark data to a CSV file.
- B) Extracting transferred files (like images or HTML) from the capture.
- C) Saving a capture filter for later use.
- D) Sending a packet back onto the network.

**Answer**: B

**Term Explanations**:
- **Export Objects**: A feature (File -> Export Objects -> HTTP/SMB) to recover files from traffic.

**Reasoning**:
- **Correct**: Forensics experts use this to reconstruct what was downloaded.
- **Incorrect**: Exporting to CSV is a different menu. Sending packets is "Packet Injection" (not a Wireshark specialty).

---

### Q35: You see a 'DHCP Discover' message. What is the destination IP address of this packet?
- A) 127.0.0.1
- B) 0.0.0.0
- C) 255.255.255.255
- D) The DHCP Server's address.

**Answer**: C

**Term Explanations**:
- **DHCP Discover**: The first step in DORA where a client looks for a server.
- **Broadcast**: Sending to everyone on the local subnet.

**Reasoning**:
- **Correct**: Since the client doesn't have an IP or the server's IP, it must broadcast.
- **Incorrect**: 0.0.0.0 is the source address of the client in this phase.

---

### Q36: What is 'TCP Fast Open' (TFO)?
- A) Skipping the handshake entirely.
- B) Sending data within the SYN packet itself.
- C) Using UDP instead of TCP.
- D) A faster way to close a connection.

**Answer**: B

**Term Explanations**:
- **TFO**: An experimental extension to speed up subsequent connections to a known server.

**Reasoning**:
- **Correct**: By including a cookie, a client can send data with the SYN, reducing the RTT for the first byte of data.
- **Incorrect**: Handshake still "happens" but data is piggybacked.

---

### Q37: In a VoIP capture, which protocol is typically used for the actual high-speed audio data?
- A) SIP
- B) H.323
- C) RTP
- D) TCP

**Answer**: C

**Term Explanations**:
- **RTP (Real-time Transport Protocol)**: Designed for end-to-end delivery of real-time data.
- **SIP**: Used for signaling (setting up the call).

**Reasoning**:
- **Correct**: RTP runs over UDP for speed.
- **Incorrect**: SIP/H.323 are for "calling," but not for the "voice." TCP is too slow (retransmissions cause lag).

---

### Q38: What does 'Malformed Packet' mean in Wireshark?
- A) The packet is encrypted.
- B) The packet does not follow the protocol specifications (e.g., wrong length field).
- C) The packet was sent by a Mac computer.
- D) The packet is a duplicate.

**Answer**: B

**Term Explanations**:
- **Malformed**: Improperly shaped or structured.

**Reasoning**:
- **Correct**: It usually indicates a bugs in the protocol stack or a deliberate attempt to crash a system with invalid data.
- **Incorrect**: Encryption makes data look like "Data," not malformed.

---

### Q39: Which of these would be a "Coloring Rule" trigger for a 'Broken' TCP session?
- A) `tcp.analysis.flags`
- B) `tcp.flags.syn == 1`
- C) `http`
- D) `ip.version == 4`

**Answer**: A

**Term Explanations**:
- **TCP Analysis Flags**: Meta-tags Wireshark adds to highlight retransmissions, lost segments, and keep-alives.

**Reasoning**:
- **Correct**: Wireshark uses these flags to color packets black (RST/Retransmit) by default.
- **Incorrect**: B, C, and D are standard protocol filters.

---

### Q40: What is the 'Sequence Number' in TCP used for?
- A) To count the number of packets sent.
- B) To track the number of bytes sent and ensure proper ordering.
- C) To identify the user.
- D) To encrypt the payload.

**Answer**: B

**Term Explanations**:
- **Sequence Number**: A 32-bit counter representing the byte stream offset.

**Reasoning**:
- **Correct**: TCP is a stream-oriented protocol; this number allows the receiver to reassemble data correctly even if packets arrive out-of-order.
- **Incorrect**: It counts bytes, not packets.

---

### Q41: Which ICMP type is used for a standard 'Ping' Request?
- A) Type 0
- B) Type 3
- C) Type 8
- D) Type 11

**Answer**: C

**Term Explanations**:
- **Type 8**: Echo Request.
- **Type 0**: Echo Reply.
- **Type 3**: Destination Unreachable.

**Reasoning**:
- **Correct**: ICMP Type 8 is the standard "knock" on the door.
- **Incorrect**: Type 0 is the response to that knock.

---

### Q42: In a DNS response, what does the 'RCODE' (Response Code) of 3 signify?
- A) Success
- B) Server Failure
- C) NXDOMAIN (Non-Existent Domain)
- D) Format Error

**Answer**: C

**Term Explanations**:
- **NXDOMAIN**: The queried domain name does not exist in the DNS system.

**Reasoning**:
- **Correct**: Very common when you mistype a website URL.
- **Incorrect**: 0 is success. 2 is server failure.

---

### Q43: What is 'Traffic Shifting' or 'TCP Slow Start'?
- A) An algorithm that increases the congestion window size gradually.
- B) A physical hardware failure.
- C) Limiting the bandwidth manually.
- D) A type of encryption delay.

**Answer**: A

**Term Explanations**:
- **Slow Start**: Part of TCP congestion control where the window starts small and doubles each RTT.

**Reasoning**:
- **Correct**: Prevents immediate network congestion when a new connection bursts data.
- **Incorrect**: It's a protocol optimization, not a failure.

---

### Q44: You see a 'TCP Segment of a reassembled PDU' in the info column. What is a PDU?
- A) Protocol Data Unit.
- B) Parallel Data Utility.
- C) Packet Delivery Union.
- D) Priority Data Unit.

**Answer**: A

**Term Explanations**:
- **PDU**: The generic name for data at a specific layer (Segment at L4, Packet at L3, Frame at L2).

**Reasoning**:
- **Correct**: In this context, it means Wireshark has combined multiple TCP segments to show you the full Application layer message (like a large JPG image).
- **Incorrect**: Others are made-up terms.

---

### Q45: In a TLS 'Client Hello', what is the 'SNI' field used for?
- A) Serial Number Identification.
- B) Server Name Indication.
- C) Secure Network Interface.
- D) Session Notify Indicator.

**Answer**: B

**Term Explanations**:
- **SNI**: An extension that allows the client to tell the server which hostname it is trying to connect to during the handshake.

**Reasoning**:
- **Correct**: Crucial for hosting multiple HTTPS sites on a single IP address (Virtual Hosting).
- **Incorrect**: Without SNI, the server wouldn't know which certificate to present.

---

### Q46: Which of these is a valid way to find "Top Talkers" in a capture?
- A) Statistics -> Conversations
- B) Statistics -> Endpoints
- C) Both A and B
- D) File -> Export

**Answer**: C

**Term Explanations**:
- **Conversations**: Shows pairs of hosts and their data exchange volume.
- **Endpoints**: Shows individual hosts and their total traffic.

**Reasoning**:
- **Correct**: Both tools allow sorting by Bytes or Packets to identify the busiest devices.
- **Incorrect**: Exporting is for saving.

---

### Q47: What does the 'TCP Span' refers to in analysis?
- A) The range of sequence numbers covered by the current capture.
- B) The physical distance between the sender and receiver.
- C) The time the connection was open.
- D) The size of the Ethernet cable.

**Answer**: A

**Term Explanations**:
- **Sequence Span**: The difference between the highest and lowest sequence number seen in a session.

**Reasoning**:
- **Correct**: Used to estimate how much data was transferred if the start/end packets are missing.
- **Incorrect**: Others are non-technical or physical metrics.

---

### Q48: If you see an HTTP request with `Authorization: Basic dXNlcjpwYXNz`, what is the password?
- A) It is encrypted and cannot be read.
- B) It is Base64 encoded and can be easily decoded (user:pass).
- C) It is a hash.
- D) It is the MAC address of the user.

**Answer**: B

**Term Explanations**:
- **Base64**: A binary-to-text encoding scheme. Not encryption.

**Reasoning**:
- **Correct**: HTTP Basic Auth is notoriously insecure as the credentials are sent in clear-text Base64.
- **Incorrect**: It is not a hash (which is one-way) or encryption (which requires a key).

---

### Q49: What is 'Passive OS Fingerprinting' in the context of Wireshark?
- A) Scanning the target with Nmap.
- B) Analyzing TTL, Window Size, and TCP Options to guess the operating system.
- C) Looking at the MAC address manufacturer.
- D) Asking the user for their OS version.

**Answer**: B

**Term Explanations**:
- **Fingerprinting**: Identifying characteristics unique to a specific software stack.

**Reasoning**:
- **Correct**: Windows, Linux, and iOS all have different default TTLs (128 vs 64) and different TCP option orders.
- **Incorrect**: Nmap is "Active." MAC addresses only tell you the hardware vendor, not the OS.

---

### Q50: Which protocol uses 'Community Strings' (like 'public' or 'private')?
- A) HTTP
- B) SNMP
- C) SMTP
- D) SSH

**Answer**: B

**Term Explanations**:
- **SNMP (Simple Network Management Protocol)**: Used for monitoring and managing network devices.
- **Community String**: A plaintext password used in SNMP v1/v2c.

**Reasoning**:
- **Correct**: Vulnerable to sniffing; Wireshark will clearly show these strings if unencrypted.
- **Incorrect**: Other protocols use standard usernames/passwords or keys.

---

### Q51: What is 'TCP SACK Permitted' in a SYN packet?
- A) A request to use Selective Acknowledgments for this session.
- B) A flag indicating the packet is a secret acknowledgment.
- C) An instruction to ignore checksums.
- D) A redundant field with no purpose.

**Answer**: A

**Term Explanations**:
- **SACK Permitted**: A TCP option exchange during the handshake to negotiate SACK capability.

**Reasoning**:
- **Correct**: If both sides support it, they can use SACK to handle packet loss more efficiently.
- **Incorrect**: It's not secret and checksums are never ignored in standard TCP.

---

### Q52: Which filter shows TCP packets containing the 'RST' (Reset) flag?
- A) `tcp.flags.reset == 1`
- B) `tcp.flags.rst == 1`
- C) `tcp.reset == true`
- D) `tcp.flags == 0x04`

**Answer**: B

**Term Explanations**:
- **RST Flag**: Used to abruptly terminate a connection, often due to an error or a closed port.

**Reasoning**:
- **Correct**: `tcp.flags.rst` is the standard boolean filter in Wireshark.
- **Incorrect**: Reset is not the field name. 0x04 is the bit value but B is more readable and standard.

---

### Q53: You see an IP packet with the 'More Fragments' (MF) bit set to 1. This means:
- A) This is the last fragment of a large packet.
- B) More fragments follow this one.
- C) The packet was not fragmented.
- D) The packet is corrupted.

**Answer**: B

**Term Explanations**:
- **MF Bit**: A flag in the IP header used during reassembly.

**Reasoning**:
- **Correct**: If MF=1, the receiver knows it must wait for at least one more fragment.
- **Incorrect**: If MF=0 and the offset is not zero, it's the last fragment.

---

### Q54: What does a 'Negative Delta Time' in a capture typically indicate?
- A) The packets traveled back in time.
- B) Packets were captured out of chronological order (common in multi-interface captures).
- C) A network collision occurred.
- D) The server is faster than the client.

**Answer**: B

**Term Explanations**:
- **Capture Order**: Wireshark usually sorts by capture time, but jitter in disk writing or multi-core capture can sometimes cause anomalies.

**Reasoning**:
- **Correct**: If you capture on two interfaces simultaneously and merge them, timestamp drifts can cause negative deltas.
- **Incorrect**: Time travel is impossible.

---

### Q55: In an 802.11 (Wi-Fi) capture, what is a 'Beacon Frame'?
- A) A packet sent to transmit user data.
- B) A management frame sent by an Access Point to announce its presence (SSID).
- C) A password cracking attempt.
- D) An acknowledgment for a wireless packet.

**Answer**: B

**Term Explanations**:
- **SSID (Service Set Identifier)**: The name of the Wi-Fi network.
- **Management Frame**: Frames used for controlling and maintaining the wireless link.

**Reasoning**:
- **Correct**: Access Points broadcast Beacons periodically so clients can find available networks.
- **Incorrect**: User data uses Data frames. Acknowledgments use Control frames (ACK).

---

### Q56: What is 'Monitor Mode' on a wireless card?
- A) Connecting to a website to monitor its status.
- B) A mode that allows the card to listen to all traffic on a channel without associating with an AP.
- C) A mode for extending battery life.
- D) The same as 'Promiscuous Mode'.

**Answer**: B

**Term Explanations**:
- **Monitor Mode**: Allows capturing 802.11 headers (Beacons, RTS/CTS) that are normally hidden.

**Reasoning**:
- **Correct**: Essential for wireless forensics and site surveys.
- **Incorrect**: Promiscuous mode is for Ethernet; it lets you see all traffic on a subnet you are ALREADY associated with. Monitor mode is "radio silence" listening.

---

### Q57: How does Wireshark identify the 'Round Trip Time' (RTT) for a TCP segment?
- A) By measuring the time between a data segment and its acknowledgment.
- B) By pinging the server automatically.
- C) By looking at the TTL value.
- D) It doesn't; it only shows capture time.

**Answer**: A

**Term Explanations**:
- **iRTT**: Initial RTT measured during the 3-way handshake.

**Reasoning**:
- **Correct**: Wireshark tracks sequence and acknowledgment numbers to calculate how long the round trip took.
- **Incorrect**: Wireshark is a passive stealer; it does not generate its own packets (like pings).

---

### Q58: Which filter finds all packets where the source IP is specifically in the 192.168.1.0/24 subnet?
- A) `ip.src == 192.168.1.0/24`
- B) `ip.src == 192.168.1.*`
- C) `ip.src in {192.168.1.0/24}`
- D) `ip.src == 192.168.1.0`

**Answer**: A

**Term Explanations**:
- **CIDR Notation (/24)**: Specifies a subnet mask (255.255.255.0).

**Reasoning**:
- **Correct**: Wireshark supports CIDR notation directly in display filters.
- **Incorrect**: Wildcards (*) are not standard for IP filters. B/C/D have syntax errors or are too specific.

---

### Q59: What is 'TCP Retransmission' vs 'TCP Fast Retransmission'?
- A) Fast retransmission happens before the RTO expires, triggered by 3 duplicate ACKs.
- B) Fast retransmission is only for UDP.
- C) There is no difference.
- D) Retransmission is for the first packet; Fast is for the last.

**Answer**: A

**Term Explanations**:
- **Triple Duplicate ACKs**: The signal that a packet was lost but subsequent ones arrived, necessitating an immediate re-send.

**Reasoning**:
- **Correct**: Fast retransmit avoids the long wait of the RTO timer, improving throughput.
- **Incorrect**: UDP does not retransmit.

---

### Q60: You see a 'TLS Server Hello' packet. Which field indicates the cipher suite the server has chosen?
- A) `tls.handshake.ciphersuite`
- B) `tls.server.key`
- C) `tls.record.version`
- D) `tls.handshake.random_bytes`

**Answer**: A

**Term Explanations**:
- **Cipher Suite**: A combination of authentication, encryption, and hashing algorithms (e.g., AES128-GCM-SHA256).

**Reasoning**:
- **Correct**: The server makes the final decision from the client's list and announces it here.
- **Incorrect**: Record version is the TLS protocol version. Random bytes are for key derivation.

---

### Q61: What is 'Head-of-Line Blocking' in TCP?
- A) When a large file blocks the hard drive.
- B) When a single lost packet delays the delivery of all subsequent packets in the stream.
- C) When the router is too slow.
- D) When the internet is disconnected.

**Answer**: B

**Term Explanations**:
- **In-order Delivery**: TCP's guarantee that data reaches the app in the correct sequence.

**Reasoning**:
- **Correct**: Because TCP must provide bytes in order, if packet 1 is lost, packets 2-10 must wait in the buffer until packet 1 is retransmitted.
- **Incorrect**: This is a major reason why HTTP/3 uses QUIC (UDP-based) to avoid this.

---

### Q62: Which protocol uses Port 53?
- A) HTTP
- B) DNS
- C) DHCP
- D) FTP

**Answer**: B

**Term Explanations**:
- **DNS**: Domain Name System.
- **HTTP**: Port 80/443.
- **DHCP**: Ports 67/68.

**Reasoning**:
- **Correct**: DNS queries (UDP) and zone transfers (TCP) both use port 53.
- **Incorrect**: Standard port assignments.

---

### Q63: What does 'Out-of-Order' segment mean in Wireshark?
- A) A segment arrived with a sequence number lower than the previous one received.
- B) The packet is corrupted.
- C) The packet was sent by a pirate.
- D) The session was disconnected.

**Answer**: A

**Term Explanations**:
- **Packet Jitter**: Variations in delay that cause packets to take different paths or be buffered differently.

**Reasoning**:
- **Correct**: This is common in networks with multiple redundant paths.
- **Incorrect**: It doesn't mean corruption, just that the network delivered them non-sequentially.

---

### Q64: What is the 'TCP Analysis Loss' Expert Info event?
- A) The packet was stolen.
- B) Wireshark detected a gap in sequence numbers, suggesting a packet never arrived at the capture point.
- C) The server crashed.
- D) The user closed the laptop.

**Answer**: B

**Term Explanations**:
- **Sequence Gap**: If you see Seq 100 then Seq 300, Seq 101-299 is "lost."

**Reasoning**:
- **Correct**: Useful for identifying where in the path loss is occurring.
- **Incorrect**: Wireshark can't know why a packet is missing, just that it is.

---

### Q65: Which of these is a 'Slice' filter in Wireshark to look at the first 3 bytes of an IP address?
- A) `ip.src[0:3] == c0:a8:01`
- B) `ip.src == 192.168.1`
- C) `ip.src.first3`
- D) `ip.src contains 3`

**Answer**: A

**Term Explanations**:
- **Slice Operator [start:length]**: Allows viewing specific byte offsets within a field.

**Reasoning**:
- **Correct**: `[0:3]` targets the first three bytes. `c0:a8:01` is the hex for `192.168.1`.
- **Incorrect**: Other syntaxes are not supported or are incorrect logic.

---

### Q66: What is 'Port Mirroring' (SPAN)?
- A) Copying all traffic from one switch port to another for monitoring.
- B) A type of network attack.
- C) Port forwarding on a router.
- D) An encrypted port.

**Answer**: A

**Term Explanations**:
- **SPAN (Switched Port Analyzer)**: Cisco term for mirroring.

**Reasoning**:
- **Correct**: This is how you use Wireshark on a switch without needing a Hub or a Network Tap.
- **Incorrect**: It's a management feature, not an attack.

---

### Q67: In a VoIP call, what is 'Jitter'?
- A) The volume of the voice.
- B) The variation in packet delay.
- C) The background noise.
- D) The number of dropped calls.

**Answer**: B

**Term Explanations**:
- **Jitter Buffer**: A buffer used by VoIP software to smooth out jitter before playing audio.

**Reasoning**:
- **Correct**: High jitter leads to robotic or stuttering voices.
- **Incorrect**: Statistics like volume or noise are not network protocol metrics.

---

### Q68: What is the 'Frame Check Sequence' (FCS)?
- A) A password for the frame.
- B) A checksum at the end of an Ethernet frame to detect errors.
- C) The sequence number of a packet.
- D) The MAC address.

**Answer**: B

**Term Explanations**:
- **FCS**: 4 bytes at the end of an Ethernet frame that use CRC-32.

**Reasoning**:
- **Correct**: If the FCS doesn't match upon arrival, the NIC usually drops the frame silently.
- **Incorrect**: Wireshark often doesn't show this unless the NIC is configured to pass "Bad Frames."

---

### Q69: If you see 'TCP ACKed unseen segment', what does it mean?
- A) The ACK acknowledges data that was never captured by Wireshark.
- B) The ACK is fake.
- C) The connection is encrypted.
- D) The sender is lying.

**Answer**: A

**Term Explanations**:
- **Partial Capture**: When the capture started after the connection was already established, or some data packets were dropped by the capture engine.

**Reasoning**:
- **Correct**: Wireshark sees an ACK for Seq 5000 but it only captured up to Seq 1000.
- **Incorrect**: Common in large network captures where the disk can't keep up.

---

### Q70: Which filter would find all HTTP POST requests?
- A) `http.request.method == "POST"`
- B) `http.post == 1`
- C) `tcp.port == 80 and data`
- D) `http contains "submit"`

**Answer**: A

**Term Explanations**:
- **Request Method**: Standard HTTP verbs (GET, POST, PUT, DELETE).

**Reasoning**:
- **Correct**: The most reliable way to identify data-submission traffic.
- **Incorrect**: B is invalid syntax. C is too broad. D is speculative.

---

### Q71: What is 'SSL/TLS Heartbleed' (CVE-2014-0160) from a Wireshark perspective?
- A) A massive file transfer.
- B) An unusually large Heartbeat Response containing memory data.
- C) A SYN flood.
- D) An expired certificate.

**Answer**: B

**Term Explanations**:
- **Heartbeat**: A TLS extension to keep connections alive.
- **Memory Leak**: The attack allows reading 64KB of server memory.

**Reasoning**:
- **Correct**: You would see a small heartbeat request followed by a maximum-sized response (even though the request only asked for a few bytes).
- **Incorrect**: Other options are unrelated protocol events.

---

### Q72: Which protocol uses Port 445?
- A) HTTP
- B) SMB (Microsoft Directory Services)
- C) SSH
- D) RDP

**Answer**: B

**Term Explanations**:
- **SMB (Server Message Block)**: Used for file sharing and printer sharing in Windows.
- **RDP**: Port 3389.

**Reasoning**:
- **Correct**: Port 445 is the modern port for SMB over TCP/IP without NetBIOS.
- **Incorrect**: SSH is 22. HTTP is 80.

---

### Q73: What is the 'Relative Sequence Number' in Wireshark?
- A) A number starting at 0 for the first segment seen in the capture.
- B) The actual 32-bit number from the header.
- C) The sequence number of a relative's computer.
- D) A random number.

**Answer**: A

**Term Explanations**:
- **Absolute Sequence Number**: The real 32-bit random number (e.g., 345234123).
- **Relative**: A Wireshark abstraction (Right click TCP -> Protocol Preferences -> Relative Seq) to make analysis easier.

**Reasoning**:
- **Correct**: It's much easier to track "Progression from 0 to 1460" than "345234123 to 345235583."
- **Incorrect**: B is the Absolute number.

---

### Q74: In ICMP, what is 'Type 11, Code 0'?
- A) Destination Port Unreachable.
- B) Time to Live exceeded in transit.
- C) Echo Reply.
- D) Redirect for Host.

**Answer**: B

**Term Explanations**:
- **Type 11**: Time Exceeded.
- **Code 0**: TTL expired in transit (standard). Code 1 is fragmentation reassembly timeout.

**Reasoning**:
- **Correct**: This is what you see in the output of a `traceroute` command.
- **Incorrect**: Port unreachable is Type 3. Echo reply is Type 0.

---

### Q75: What is 'Capture Filter' for traffic between two hosts A (1.1.1.1) and B (2.2.2.2)?
- A) `host 1.1.1.1 and host 2.2.2.2`
- B) `ip.addr == 1.1.1.1 and ip.addr == 2.2.2.2`
- C) `src 1.1.1.1 and dst 2.2.2.2`
- D) `gateway 1.1.1.1`

**Answer**: A

**Term Explanations**:
- **host [IP]**: BPF keyword for source OR destination.

**Reasoning**:
- **Correct**: This captures any packet where one of the IPs is 1.1.1.1 AND the other is 2.2.2.2.
- **Incorrect**: B is Display Filter syntax. C is directional (it would miss the replies).

---

### Q76: Which tool in Wireshark allows you to compare the load times of different web resources?
- A) Statistics -> HTTP -> Requests
- B) Statistics -> HTTP -> Load Distribution
- C) File -> Export Objects -> HTTP
- D) Statistics -> Flow Graph

**Answer**: B

**Term Explanations**:
- **Load Distribution**: Breaks down requests by server or resource to show performance.

**Reasoning**:
- **Correct**: Helpful for web performance optimization.
- **Incorrect**: Requests tool counts them. Exporting saves them.

---

### Q77: What is an 'ARP Spoofing' attack?
- A) Flooding the network with random MACs.
- B) Sending unsolicited ARP replies to link the attacker's MAC with a victim's IP.
- C) Cracking a Wi-Fi password.
- D) Changing your own IP address.

**Answer**: B

**Term Explanations**:
- **Man-in-the-middle (MITM)**: An attack where traffic flows through the attacker's machine.

**Reasoning**:
- **Correct**: It tricks the switch or other hosts into sending traffic to the wrong machine.
- **Incorrect**: Changing your IP is just "IP change," not an ARP attack on others.

---

### Q78: Which field in the IPv4 header is used to handle fragmentation?
- A) Identification, Flags, and Fragment Offset.
- B) Source and Destination IP.
- C) Protocol.
- D) Checksum.

**Answer**: A

**Term Explanations**:
- **Identification**: Links fragments of the same packet.
- **Flags**: MF and DF bits.
- **Offset**: Tells where this chunk fits in the original packet.

**Reasoning**:
- **Correct**: These three fields together allow for reassembly of split packets.
- **Incorrect**: IP addresses identifying the hosts, but not the fragment structure.

---

### Q79: What happens if you apply the filter `!ip`?
- A) You see only non-IP traffic (like ARP, STP, CDP).
- B) You see nothing.
- C) You see only IPv6 traffic.
- D) It crashes Wireshark.

**Answer**: A

**Term Explanations**:
- **! (NOT)**: Logical negation operator.

**Reasoning**:
- **Correct**: This filter is great for finding lower-level network maintenance protocols.
- **Incorrect**: IPv6 is also part of the `ip` (generic) field usually, or you can use `!ip and !ipv6`.

---

### Q80: In a TCP stream, what is the 'Next Sequence Number'?
- A) The sequence number of the current packet + its payload length.
- B) The sequence number of the next packet in the list.
- C) Random.
- D) Always 0.

**Answer**: A

**Term Explanations**:
- **Cumulative ACK**: The acknowledgment number sent by the receiver which matches the sender's next expected sequence number.

**Reasoning**:
- **Correct**: If Seq=10, Len=1000, then Next Seq=1010.
- **Incorrect**: It's a calculated value, not the index in the packet list.

---

### Q81: What is 'Netflow' compared to Wireshark?
- A) Netflow captures headers and metadata (like phone records); Wireshark captures everything (like a tape recording).
- B) Netflow is faster for decryption.
- C) Netflow is a Wireshark plugin.
- D) There is no difference.

**Answer**: A

**Term Explanations**:
- **Flow Data**: Information about who talked to whom, when, and for how long.

**Reasoning**:
- **Correct**: Netflow (IPFIX) is used for high-capacity trunk monitoring where saving every byte is impossible.
- **Incorrect**: They are complementary technologies.

---

### Q82: Which DHCP message is the server's confirmation of the lease?
- A) DHCP Discover
- B) DHCP Offer
- C) DHCP Request
- D) DHCP ACK

**Answer**: D

**Term Explanations**:
- **DORA Process**: Discover -> Offer -> Request -> Acknowledgment.

**Reasoning**:
- **Correct**: The 'A' in DORA is the final step where the server says "Yes, the IP is yours."
- **Incorrect**: Offer is the server proposing an IP. Request is the client accepting it.

---

### Q83: Which Wireshark feature allows you to see the HEX data and ASCII side-by-side?
- A) Packet List
- B) Packet Details
- C) Packet Bytes
- D) Expert Info

**Answer**: C

**Term Explanations**:
- **Packet Bytes**: The bottom pane in the standard Wireshark layout.

**Reasoning**:
- **Correct**: Used for manual inspection of payloads.
- **Incorrect**: Packet Details shows the dissected protocols (middle pane).

---

### Q84: What does the filter `http.response.code == 200` find?
- A) All successful web page downloads.
- B) All website errors.
- C) All logins.
- D) All secure connections.

**Answer**: A

**Term Explanations**:
- **HTTP 200 OK**: The standard response for successful HTTP requests.

**Reasoning**:
- **Correct**: Filters out redirects (3xx) and errors (4xx/5xx).
- **Incorrect**: Errors would be 400+, secure is 443/TLS.

---

### Q85: What is 'Promiscuous Mode'?
- A) A mode for high-speed gaming.
- B) A setting that allows a NIC to pass all traffic it receives to the CPU, regardless of the destination MAC.
- C) An encryption mode.
- D) Disabling the firewall.

**Answer**: B

**Term Explanations**:
- **Destination MAC**: Ordinarily, hardware only accepts frames for its own MAC or broadcasts.

**Reasoning**:
- **Correct**: Mandatory for capturing traffic on a Hub or via Port Mirroring.
- **Incorrect**: Doesn't affect encryption or speed directly.

---

### Q86: Which filter isolates traffic that is NOT TCP or UDP?
- A) `not tcp and not udp`
- B) `!(tcp or udp)`
- C) Both A and B.
- D) `other`.

**Answer**: C

**Term Explanations**:
- **Boolean Logic**: De Morgan's Law states `!A && !B` is equivalent to `!(A || B)`.

**Reasoning**:
- **Correct**: Both filters effectively find ICMP, ARP, IGMP, etc.
- **Incorrect**: 'other' is not a keyword.

---

### Q87: What is 'TCP Segment Overlap'?
- A) Two packets with the same data.
- B) A common evasion technique where an attacker sends segments with overlapping sequence numbers to confuse IDS/IPS.
- C) A network feature for speed.
- D) Corrupted data.

**Answer**: B

**Term Explanations**:
- **IDS (Intrusion Detection System)**: Security tool that monitors for attacks.

**Reasoning**:
- **Correct**: Different operating systems handle overlaps differently (First vs last), allowing attackers to hide payloads.
- **Incorrect**: It's a security anomaly.

---

### Q88: In Wireshark, what does 'Filter Expressions' button (near the filter bar) do?
- A) Deletes your capture.
- B) Opens a dialog to help build complex filters by browsing fields and operators.
- C) Changes the color theme.
- D) Connects to the internet.

**Answer**: B

**Term Explanations**:
- **UI Helper**: Very useful for beginners who don't know the thousands of available field names.

**Reasoning**:
- **Correct**: It allows you to search for fields by protocol name.
- **Incorrect**: Purely a search/build tool.

---

### Q89: What is the 'TCP Analysis Flag' for a packet that is responding to a SYN but does not have the ACK bit set?
- A) TCP Out-of-Order.
- B) TCP Spurious Retransmission.
- C) Handshake Error (SYN only response).
- D) It has no flag.

**Answer**: C

**Term Explanations**:
- **SYN/ACK**: The correct second step. A SYN-only response is invalid.

**Reasoning**:
- **Correct**: Rare and usually indicates a custom/broken network stack.
- **Incorrect**: Other flags don't apply.

---

### Q90: What is 'Name Resolution' in Wireshark?
- A) Translating IPs to Domain Names or MACs to Vendor names within the display.
- B) Changing your computer name.
- C) Encrypting the hostnames.
- D) Cracking DNS passwords.

**Answer**: A

**Term Explanations**:
- **Vendor OUI**: The first 3 bytes of a MAC address identify the manufacturer (e.g., Apple, Intel).

**Reasoning**:
- **Correct**: Makes the packet list much more readable (e.g., seeing `Google.com` instead of `142.250.x.x`).
- **Incorrect**: It's an UI feature, not a network attack.

---

### Q91: Which protocol uses port 22?
- A) Telnet
- B) SSH
- C) FTP
- D) HTTP

**Answer**: B

**Term Explanations**:
- **SSH (Secure Shell)**: Encrypted replacement for Telnet.
- **Telnet**: Port 23.

**Reasoning**:
- **Correct**: Standard port for secure remote administration.
- **Incorrect**: Ports 21 (FTP), 23 (Telnet), 80 (HTTP).

---

### Q92: In an HTTP capture, what does the 'Etag' header represent?
- A) The size of the file.
- B) A unique identifier for a specific version of a resource (used for caching).
- C) The user's name.
- D) The server's IP.

**Answer**: B

**Term Explanations**:
- **Caching**: Storing copies of data locally to avoid re-downloading.

**Reasoning**:
- **Correct**: If the Etag matches the one the client already has, the server returns a '304 Not Modified'.
- **Incorrect**: Metadata for performance, not identification of users.

---

### Q93: What is 'TCP Window Full'?
- A) The sender has filled the receiver's reported window and must stop.
- B) The computer is out of memory.
- C) The internet is full of cats.
- D) The hard drive is full.

**Answer**: A

**Term Explanations**:
- **In-flight Data**: Data that has been sent but not yet acknowledged.

**Reasoning**:
- **Correct**: A performance bottleneck indicator. Wireshark flags the last packet that fills the window.
- **Incorrect**: It's a protocol state, not a system resource issue.

---

### Q94: Which filter finds all ICMP packets?
- A) `icmp`
- B) `protocol == 1`
- C) `ip.proto == 1`
- D) Both A and C.

**Answer**: D

**Term Explanations**:
- **IP Protocol Number**: 1 for ICMP, 6 for TCP, 17 for UDP.

**Reasoning**:
- **Correct**: `icmp` is the shorthand, `ip.proto == 1` is the raw header-based filter.
- **Incorrect**: `protocol` is not a valid field name.

---

### Q95: What does 'TLS Application Data' mean in a capture?
- A) The connection failed.
- B) The data is encrypted; you are seeing the scrambled payload.
- C) The server is sending a virus.
- D) The client is logging out.

**Answer**: B

**Term Explanations**:
- **Encrypted Payload**: After the handshake, actual data (HTTP, SQL, etc.) is hidden within these records.

**Reasoning**:
- **Correct**: Without decryption keys, this is all Wireshark can show.
- **Incorrect**: It's the "Meat" of the connection.

---

### Q96: Which filter shows frames where the destination MAC address is Broadcast?
- A) `eth.dst == ff:ff:ff:ff:ff:ff`
- B) `eth.broadcast == 1`
- C) `ip.addr == broadcast`
- D) `eth.addr == all`

**Answer**: A

**Term Explanations**:
- **Broadcast MAC**: A special Layer 2 address that forces every node on the link to process the frame.

**Reasoning**:
- **Correct**: Standard hex notation for the broadcast address.
- **Incorrect**: Others are invalid syntax or Layer 3 concepts.

---

### Q97: What is 'Expert Information' (Analyze -> Expert Info)?
- A) A manual for beginners.
- B) A summary of errors, warnings, and notes generated by Wireshark's protocol dissectors.
- C) A list of IPs.
- D) A password cracker.

**Answer**: B

**Term Explanations**:
- **Expert System**: Built-in logic that identifies anomalies automatically.

**Reasoning**:
- **Correct**: Essential for finding "needles in a haystack" like retransmissions or missing handsakes.
- **Incorrect**: It's an analysis summary.

---

### Q98: You see an HTTP request for `favicon.ico`. What is this?
- A) A malicious file.
- B) The small icon displayed on browser tabs.
- C) A cookie.
- D) A database.

**Answer**: B

**Term Explanations**:
- **Standard Resource**: Most browsers automatically request this for every site.

**Reasoning**:
- **Correct**: It's a harmless, standard web browser behavior.
- **Incorrect**: It's not an attack or a cookie.

---

### Q99: What is 'TCP Port 0'?
- A) The fastest port.
- B) A reserved/invalid port number, often used by scanners to elicit an error.
- C) The administrative port.
- D) The port for Wi-Fi.

**Answer**: B

**Term Explanations**:
- **Scanning**: Probing ports to see how the OS responds.

**Reasoning**:
- **Correct**: RFCs forbid using Port 0 for communication, so it's a "red flag" in traffic.
- **Incorrect**: No legitimate app uses it.

---

### Q100: What is the most important rule when using Wireshark on a production network?
- A) Capture everything forever.
- B) Ensure you have legal authorization and do not overwhelm the system with capture files.
- C) Use the brightest colors.
- D) Run it as a non-admin user.

**Answer**: B

**Term Explanations**:
- **Privacy/Legal**: Capturing traffic can reveal sensitive data (passwords, PII).
- **Disk Usage**: Capturing at 1Gbps will fill 1GB of disk space in 8 seconds.

**Reasoning**:
- **Correct**: Professionalism and caution are paramount in real-world security analysis.
- **Incorrect**: A will crash the disk. C is cosmetic. D often lacks the permissions to use the driver.

---
