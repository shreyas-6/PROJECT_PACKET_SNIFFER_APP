#!/usr/bin/env python3

"""
Simple Packet Sniffer with Scapy
A basic network packet sniffing tool using Scapy
"""

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
import sys
from datetime import datetime

# Global packet counter
packet_count = 0

def packet_callback(packet):
    """
    Callback function to process each captured packet
    """
    global packet_count
    packet_count += 1
    print(f"\n[Packet #{packet_count}]")
    print(f"Time: {datetime.now().strftime('%H:%M:%S.%f')[:-3]}")
    # Check if packet has IP layer
    if packet.haslayer(IP):
        ip_src = packet[IP].src
        ip_dst = packet[IP].dst
        protocol = packet[IP].proto
        print(f"Source IP: {ip_src}")
        print(f"Destination IP: {ip_dst}")
        print(f"Protocol: {protocol}")
        # Check for TCP layer
        if packet.haslayer(TCP):
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            flags = packet[TCP].flags
            print(f"TCP Source Port: {src_port}")
            print(f"TCP Destination Port: {dst_port}")
            print(f"TCP Flags: {flags}")
        # Check for UDP layer
        elif packet.haslayer(UDP):
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            print(f"UDP Source Port: {src_port}")
            print(f"UDP Destination Port: {dst_port}")
        # Check for ICMP layer
        elif packet.haslayer(ICMP):
            icmp_type = packet[ICMP].type
            icmp_code = packet[ICMP].code
            print(f"ICMP Type: {icmp_type}")
            print(f"ICMP Code: {icmp_code}")
    # Print packet summary
    print(f"Summary: {packet.summary()}")
    print("-" * 60)

def http_packet_callback(packet):
    """
    Callback function specifically for HTTP packets
    """
    global packet_count
    if packet.haslayer(TCP) and packet.haslayer(Raw):
        # Check if it's HTTP traffic (port 80 or common HTTP ports)
        if packet[TCP].dport == 80 or packet[TCP].sport == 80:
            packet_count += 1
            print(f"\n[HTTP Packet #{packet_count}]")
            print(f"Time: {datetime.now().strftime('%H:%M:%S')}")
            print(f"Source: {packet[IP].src}:{packet[TCP].sport}")
            print(f"Destination: {packet[IP].dst}:{packet[TCP].dport}")
            # Try to extract HTTP payload
            try:
                payload = packet[Raw].load.decode('utf-8', errors='ignore')
                if 'HTTP' in payload or 'GET' in payload or 'POST' in payload:
                    print(f"\nHTTP Data Preview:")
                    print(payload[:200])  # First 200 characters
            except:
                pass
            print("-" * 60)

def dns_packet_callback(packet):
    """
    Callback function specifically for DNS packets
    """
    global packet_count
    if packet.haslayer(DNS) and packet.haslayer(DNSQR):
        packet_count += 1
        print(f"\n[DNS Query #{packet_count}]")
        print(f"Time: {datetime.now().strftime('%H:%M:%S')}")
        print(f"Source: {packet[IP].src}")
        print(f"Query: {packet[DNSQR].qname.decode('utf-8')}")
        print("-" * 60)

def sniff_all_packets(count=0):
    """
    Sniff all network packets
    count=0 means infinite, otherwise stop after count packets
    """
    print("\n[*] Starting packet capture...")
    print("[*] Press Ctrl+C to stop\n")
    try:
        sniff(prn=packet_callback, count=count, store=False)
    except KeyboardInterrupt:
        print(f"\n\n[*] Capture stopped by user")
        print(f"[*] Total packets captured: {packet_count}")

def sniff_http_packets(count=0):
    """
    Sniff only HTTP traffic (port 80)
    """
    print("\n[*] Starting HTTP packet capture...")
    print("[*] Press Ctrl+C to stop\n")
    try:
        sniff(filter="tcp port 80 or tcp port 443",prn=http_packet_callback,count=count,store=False)
    except KeyboardInterrupt:
        print(f"\n\n[*] Capture stopped by user")
        print(f"[*] Total HTTP packets captured: {packet_count}")

def sniff_dns_packets(count=0):
    """
    Sniff only DNS traffic (port 53)
    """
    print("\n[*] Starting DNS packet capture...")
    print("[*] Press Ctrl+C to stop\n")

    try:
        sniff(filter="udp port 53", prn=dns_packet_callback, count=count, store=False)
    except KeyboardInterrupt:
        print(f"\n\n[*] Capture stopped by user")
        print(f"[*] Total DNS queries captured: {packet_count}")

def main():
    """
    Main function with menu interface
    """
    global packet_count
    print("=" * 60)
    print("PYTHON PACKET SNIFFER WITH SCAPY")
    print("Network Traffic Analysis Tool")
    print("=" * 60)
    print("\n[!] WARNING: Packet sniffing requires root privileges")
    print("[!] Only sniff networks you own or have permission to monitor")
    while True:
        packet_count = 0  # Reset counter for each capture
        print("\n" + "=" * 60)
        print("Options:")
        print("1. Sniff all packets")
        print("2. Sniff HTTP traffic only")
        print("3. Sniff DNS queries only")
        print("4. Exit")
        print("=" * 60)
        choice = input("\nSelect option (1-4): ")
        if choice == "1":
            sniff_all_packets()
        elif choice == "2":
            sniff_http_packets()
        elif choice == "3":
            sniff_dns_packets()
        elif choice == "4":
            print("\n[*] Exiting Packet Sniffer")
            sys.exit(0)
        else:
            print("[!] Invalid option. Please select 1-4.")

if __name__ == "__main__":
    import os
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[*] Sniffer interrupted by user")
        print("[*] Exiting...")
        sys.exit(0)
    except Exception as e:
        print(f"\n[!] Error: {e}")
        sys.exit(1)

