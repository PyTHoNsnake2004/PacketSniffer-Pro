#!/usr/bin/env python3
"""
PacketSniffer Pro - Kali Linux Wireshark-like Edition
Advanced network packet analyzer with continuous real-time capture and security alerts
"""

import sys
import os
import subprocess
import platform
import time
from datetime import datetime
from collections import defaultdict, deque
import json
import threading
import queue
import signal
from typing import Optional, Dict, List, Tuple, Any
import pickle

# Check if we're on Kali Linux (or any Linux for that matter)
def check_linux():
    """Verify we're running on Linux"""
    return platform.system().lower() == 'linux'

# Install dependencies if needed
def install_dependencies():
    """Install required dependencies for Linux"""
    print("🔧 Installing dependencies for PacketSniffer Pro...")
    
    # Check if we're on Debian/Kali
    is_debian = False
    try:
        with open('/etc/os-release', 'r') as f:
            if 'debian' in f.read().lower() or 'kali' in f.read().lower():
                is_debian = True
    except:
        pass
    
    if is_debian:
        required_packages = [
            "python3-pip",
            "python3-pyqt5",
            "python3-scapy",
            "libpcap-dev",
            "tshark",
            "wireshark-common",
            "tcpdump",
            "net-tools",
            "iproute2"
        ]
        
        print("\n📦 Installing required packages...")
        try:
            # Update package list
            subprocess.run(['apt-get', 'update'], check=True, capture_output=True)
            
            # Install required packages
            for pkg in required_packages:
                try:
                    subprocess.run(['apt-get', 'install', '-y', pkg], check=True, capture_output=True)
                    print(f"  ✓ {pkg} installed")
                except:
                    print(f"  ✗ Failed to install {pkg}")
            
            print("\n✅ Installation complete!")
            
        except Exception as e:
            print(f"\n❌ Error: {e}")
            print("\nRun manually: sudo apt-get install " + " ".join(required_packages))
    else:
        # For non-Debian systems (Windows, other Linux)
        print("Installing Python packages via pip...")
        try:
            subprocess.run([sys.executable, '-m', 'pip', 'install', 'pyqt5', 'scapy'], check=True)
            print("✅ Python packages installed")
        except Exception as e:
            print(f"❌ Error installing packages: {e}")
            print("\nRun manually: pip install pyqt5 scapy")

# Import Scapy for packet capture
try:
    import scapy.all as scapy
    from scapy.layers import http, dns, inet, dhcp
    from scapy.layers.inet import TCP, UDP, IP, ICMP
    from scapy.layers.l2 import ARP, Ether
    from scapy.packet import Raw
    # Try to import IPv6, but don't fail if not available
    try:
        from scapy.layers import inet6
        from scapy.layers.inet6 import IPv6
        IPV6_AVAILABLE = True
    except ImportError:
        IPV6_AVAILABLE = False
        inet6 = None
        IPv6 = None
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

# PyQt5 for GUI
try:
    from PyQt5.QtWidgets import *
    from PyQt5.QtCore import *
    from PyQt5.QtGui import *
    PYQT_AVAILABLE = True
except ImportError:
    PYQT_AVAILABLE = False

class SecurityAlert:
    """Class to store security alerts"""
    def __init__(self, alert_type, severity, source, destination, description, timestamp):
        self.alert_type = alert_type
        self.severity = severity  # "Low", "Medium", "High", "Critical"
        self.source = source
        self.destination = destination
        self.description = description
        self.timestamp = timestamp
        self.acknowledged = False

class RealTimeCaptureThread(QThread):
    """Thread for continuous real-time packet capture like Wireshark"""
    # Define signals as class attributes
    packet_received = pyqtSignal(object)
    capture_status = pyqtSignal(str, str)
    error_occurred = pyqtSignal(str)
    packet_count = pyqtSignal(int)
    capture_started = pyqtSignal()
    capture_stopped = pyqtSignal()
    security_alert = pyqtSignal(object)  # New signal for security alerts
    
    def __init__(self, filter_expr="", interface=None, buffer_size=5000):
        super().__init__()
        self.filter_expr = filter_expr
        self.interface = interface
        self.buffer_size = buffer_size
        self.running = False
        self._packet_count = 0
        self.packet_queue = queue.Queue(maxsize=1000)
        self.sniffer_thread = None
        
        # Security monitoring attributes
        self.alert_history = deque(maxlen=1000)
        self.arp_cache = {}
        self.icmp_requests = defaultdict(list)
        self.suspicious_ips = defaultdict(int)
        self.port_scans = defaultdict(list)
        self.syn_flood = defaultdict(list)
        self.ping_flood = defaultdict(list)
        self.alert_thresholds = {
            "arp_spoof": 2,
            "ping_flood": 50,
            "syn_flood": 100,
            "port_scan": 20,
            "icmp_redirect": 1,
            "smb_attack": 5
        }
        
    def run(self):
        """Main capture loop - continuous like Wireshark"""
        self.running = True
        self._packet_count = 0
        self.capture_status.emit("info", f"Starting continuous capture with filter: {self.filter_expr}")
        self.capture_started.emit()
        
        try:
            # Use sniff in a separate thread for better performance
            self.sniffer_thread = threading.Thread(
                target=self._sniff_packets,
                daemon=True
            )
            self.sniffer_thread.start()
            
            # Process packets from queue
            while self.running:
                try:
                    packet = self.packet_queue.get(timeout=0.1)
                    if packet:
                        self._packet_count += 1
                        self.packet_count.emit(self._packet_count)
                        self.packet_received.emit(packet)
                        
                        # Analyze packet for security threats
                        self.analyze_packet_security(packet)
                except queue.Empty:
                    continue
                    
        except Exception as e:
            error_msg = f"Capture error: {str(e)}"
            self.error_occurred.emit(error_msg)
        finally:
            self.capture_stopped.emit()
            self.capture_status.emit("info", "Capture stopped")
    
    def _sniff_packets(self):
        """Sniff packets and put them in queue"""
        try:
            scapy.sniff(
                prn=lambda x: self._queue_packet(x),
                filter=self.filter_expr if self.filter_expr else None,
                store=False,
                stop_filter=lambda x: not self.running,
                iface=self.interface if self.interface else None,
                promisc=True
            )
        except PermissionError:
            self.packet_queue.put(None)  # Signal error
            error_msg = "Permission denied. Run with administrator privileges!"
            self.error_occurred.emit(error_msg)
        except Exception as e:
            self.packet_queue.put(None)  # Signal error
            self.error_occurred.emit(f"Sniff error: {str(e)}")
    
    def _queue_packet(self, packet):
        """Queue packet for processing"""
        if self.running:
            try:
                self.packet_queue.put_nowait(packet)
            except queue.Full:
                # Drop oldest packet if queue is full (like Wireshark)
                try:
                    self.packet_queue.get_nowait()  # Remove oldest
                    self.packet_queue.put_nowait(packet)  # Add new
                except:
                    pass
    
    def analyze_packet_security(self, packet):
        """Analyze packet for security threats in real-time"""
        try:
            current_time = time.time()
            
            # ARP Spoofing Detection
            if ARP in packet:
                self.detect_arp_spoofing(packet, current_time)
            
            # ICMP/Ping Flood Detection
            if ICMP in packet:
                self.detect_icmp_attacks(packet, current_time)
            
            # TCP SYN Flood Detection
            if TCP in packet and packet[TCP].flags == 2:  # SYN flag
                self.detect_syn_flood(packet, current_time)
            
            # Port Scan Detection
            if TCP in packet or UDP in packet:
                self.detect_port_scan(packet, current_time)
            
            # Ping Sweep Detection
            if ICMP in packet and packet[ICMP].type == 8:  # Echo request
                self.detect_ping_sweep(packet, current_time)
            
            # Suspicious Protocols
            self.detect_suspicious_protocols(packet, current_time)
            
        except Exception as e:
            print(f"Security analysis error: {e}")
    
    def detect_arp_spoofing(self, packet, current_time):
        """Detect ARP spoofing attacks"""
        try:
            src_ip = packet[ARP].psrc
            src_mac = packet[ARP].hwsrc
            
            # Check if we've seen this IP with a different MAC
            if src_ip in self.arp_cache:
                if self.arp_cache[src_ip] != src_mac:
                    alert = SecurityAlert(
                        "ARP Spoofing",
                        "High",
                        f"{src_ip} ({src_mac})",
                        "Network",
                        f"Possible ARP spoofing: IP {src_ip} changed MAC from {self.arp_cache[src_ip]} to {src_mac}",
                        datetime.now()
                    )
                    self.security_alert.emit(alert)
                    self.alert_history.append(alert)
            else:
                self.arp_cache[src_ip] = src_mac
        except:
            pass
    
    def detect_icmp_attacks(self, packet, current_time):
        """Detect ICMP-based attacks"""
        try:
            if IP in packet:
                src_ip = packet[IP].src
                
                # ICMP Redirect (potential MITM)
                if ICMP in packet and packet[ICMP].type == 5:
                    alert = SecurityAlert(
                        "ICMP Redirect",
                        "Medium",
                        src_ip,
                        packet[IP].dst,
                        "ICMP redirect packet detected - possible MITM attack",
                        datetime.now()
                    )
                    self.security_alert.emit(alert)
                    self.alert_history.append(alert)
                
                # Ping flood detection
                if ICMP in packet and packet[ICMP].type == 8:  # Echo request
                    self.ping_flood[src_ip].append(current_time)
                    
                    # Clean old entries
                    self.ping_flood[src_ip] = [t for t in self.ping_flood[src_ip] 
                                              if current_time - t < 1]
                    
                    # Check for ping flood
                    if len(self.ping_flood[src_ip]) > self.alert_thresholds["ping_flood"]:
                        alert = SecurityAlert(
                            "Ping Flood",
                            "Critical",
                            src_ip,
                            "Multiple destinations",
                            f"Ping flood detected: {len(self.ping_flood[src_ip])} ICMP echo requests in 1 second",
                            datetime.now()
                        )
                        self.security_alert.emit(alert)
                        self.alert_history.append(alert)
                        self.ping_flood[src_ip] = []  # Reset counter
        except:
            pass
    
    def detect_syn_flood(self, packet, current_time):
        """Detect SYN flood attacks"""
        try:
            if IP in packet:
                src_ip = packet[IP].src
                
                self.syn_flood[src_ip].append(current_time)
                
                # Clean old entries
                self.syn_flood[src_ip] = [t for t in self.syn_flood[src_ip] 
                                         if current_time - t < 1]
                
                # Check for SYN flood
                if len(self.syn_flood[src_ip]) > self.alert_thresholds["syn_flood"]:
                    alert = SecurityAlert(
                        "SYN Flood",
                        "Critical",
                        src_ip,
                        packet[IP].dst,
                        f"SYN flood detected: {len(self.syn_flood[src_ip])} SYN packets in 1 second",
                        datetime.now()
                    )
                    self.security_alert.emit(alert)
                    self.alert_history.append(alert)
                    self.syn_flood[src_ip] = []  # Reset counter
        except:
            pass
    
    def detect_port_scan(self, packet, current_time):
        """Detect port scanning activity"""
        try:
            if IP in packet:
                src_ip = packet[IP].src
                
                if TCP in packet:
                    dst_port = packet[TCP].dport
                elif UDP in packet:
                    dst_port = packet[UDP].dport
                else:
                    return
                
                # Track unique ports scanned
                port_key = f"{src_ip}_{packet[IP].dst}"
                self.port_scans[port_key].append((dst_port, current_time))
                
                # Clean old entries
                self.port_scans[port_key] = [(p, t) for p, t in self.port_scans[port_key]
                                            if current_time - t < 10]
                
                # Check for port scan
                unique_ports = set(p for p, _ in self.port_scans[port_key])
                if len(unique_ports) > self.alert_thresholds["port_scan"]:
                    alert = SecurityAlert(
                        "Port Scan",
                        "High",
                        src_ip,
                        packet[IP].dst,
                        f"Port scan detected: {len(unique_ports)} unique ports in 10 seconds",
                        datetime.now()
                    )
                    self.security_alert.emit(alert)
                    self.port_scans[port_key] = []  # Reset
        except:
            pass
    
    def detect_ping_sweep(self, packet, current_time):
        """Detect ping sweep (network reconnaissance)"""
        try:
            if IP in packet:
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                
                key = f"{src_ip}_sweep"
                self.icmp_requests[key].append((dst_ip, current_time))
                
                # Clean old entries
                self.icmp_requests[key] = [(ip, t) for ip, t in self.icmp_requests[key]
                                          if current_time - t < 2]
                
                # Check for ping sweep
                unique_destinations = set(ip for ip, _ in self.icmp_requests[key])
                if len(unique_destinations) > 10:
                    alert = SecurityAlert(
                        "Ping Sweep",
                        "High",
                        src_ip,
                        "Multiple destinations",
                        f"Ping sweep detected: ICMP requests to {len(unique_destinations)} different hosts",
                        datetime.now()
                    )
                    self.security_alert.emit(alert)
                    self.icmp_requests[key] = []  # Reset
        except:
            pass
    
    def detect_suspicious_protocols(self, packet, current_time):
        """Detect suspicious protocol usage"""
        try:
            suspicious = []
            
            # Check for known malicious ports
            if TCP in packet:
                dport = packet[TCP].dport
                sport = packet[TCP].sport
                
                suspicious_ports = {
                    445: "SMB (potential EternalBlue)",
                    139: "NetBIOS",
                    1433: "MSSQL",
                    3306: "MySQL",
                    3389: "RDP",
                    23: "Telnet (unencrypted)",
                    21: "FTP (unencrypted)",
                    513: "rlogin",
                    514: "rsh"
                }
                
                if dport in suspicious_ports:
                    suspicious.append(suspicious_ports[dport])
                if sport in suspicious_ports:
                    suspicious.append(f"Source {suspicious_ports[sport]}")
            
            # Check for malformed packets
            if IP in packet:
                if packet[IP].ttl == 0:
                    alert = SecurityAlert(
                        "Malformed Packet",
                        "Medium",
                        packet[IP].src,
                        packet[IP].dst,
                        "Packet with TTL=0 detected - possible attack",
                        datetime.now()
                    )
                    self.security_alert.emit(alert)
                    self.alert_history.append(alert)
            
            # Alert on suspicious protocols
            if suspicious:
                alert = SecurityAlert(
                    "Suspicious Protocol",
                    "Medium",
                    packet[IP].src if IP in packet else "Unknown",
                    packet[IP].dst if IP in packet else "Unknown",
                    f"Suspicious protocol/port: {', '.join(suspicious)}",
                    datetime.now()
                )
                self.security_alert.emit(alert)
                self.alert_history.append(alert)
                
        except Exception as e:
            pass
    
    def stop(self):
        """Stop the capture"""
        self.running = False
        if self.sniffer_thread:
            self.sniffer_thread.join(timeout=1.0)

class PacketInfo:
    """Container for packet information"""
    def __init__(self, packet):
        self.packet = packet
        self.timestamp = datetime.now()
        self.protocols = []
        self.src_ip = ""
        self.dst_ip = ""
        self.src_port = ""
        self.dst_port = ""
        self.src_mac = ""
        self.dst_mac = ""
        self.length = len(packet)
        self.info = ""
        self.summary = ""
        self.hex_view = ""
        self.payload = ""
        self.ttl = 0
        self.flags = ""
        self.window_size = 0
        self.seq_num = 0
        self.ack_num = 0
        self.is_suspicious = False
        self.suspicious_reason = []
        self.parse_packet(packet)
    
    def parse_packet(self, packet):
        """Extract information from packet"""
        # Ethernet layer
        if Ether in packet:
            self.protocols.append("Ethernet")
            try:
                self.src_mac = packet[Ether].src
                self.dst_mac = packet[Ether].dst
            except:
                pass
        
        # IP layer
        if IP in packet:
            self.protocols.append("IP")
            try:
                self.src_ip = packet[IP].src
                self.dst_ip = packet[IP].dst
                self.ttl = packet[IP].ttl
                proto = packet[IP].proto
                
                # Check for suspicious TTL
                if self.ttl == 0:
                    self.is_suspicious = True
                    self.suspicious_reason.append("TTL=0")
                
                # TCP
                if proto == 6 and TCP in packet:
                    self.protocols.append("TCP")
                    self.src_port = str(packet[TCP].sport)
                    self.dst_port = str(packet[TCP].dport)
                    self.flags = self.get_tcp_flags(packet[TCP].flags)
                    self.window_size = getattr(packet[TCP], 'window', 0)
                    self.seq_num = getattr(packet[TCP], 'seq', 0)
                    self.ack_num = getattr(packet[TCP], 'ack', 0)
                    
                    # Check for suspicious TCP flags
                    if packet[TCP].flags == 0:
                        self.is_suspicious = True
                        self.suspicious_reason.append("NULL flags")
                    elif packet[TCP].flags & 0x29:  # FIN+PSH+URG
                        self.is_suspicious = True
                        self.suspicious_reason.append("XMAS scan")
                    
                    # Application layer protocols
                    self._parse_application_layer(packet)
                    
                # UDP
                elif proto == 17 and UDP in packet:
                    self.protocols.append("UDP")
                    self.src_port = str(packet[UDP].sport)
                    self.dst_port = str(packet[UDP].dport)
                    self._parse_udp_protocols(packet)
                    
                # ICMP
                elif proto == 1 and ICMP in packet:
                    self.protocols.append("ICMP")
                    self._parse_icmp(packet)
                    
                    # Check for suspicious ICMP types
                    if packet[ICMP].type in [5, 13, 14]:  # Redirect, Timestamp
                        self.is_suspicious = True
                        self.suspicious_reason.append(f"ICMP type {packet[ICMP].type}")
                    
                else:
                    self.info = f"IP {self.src_ip} → {self.dst_ip} (Proto: {proto})"
                    
            except Exception as e:
                self.info = f"IP Packet (Parse Error: {str(e)})"
        
        # IPv6 - check if IPv6 is available
        elif IPV6_AVAILABLE and IPv6 and IPv6 in packet:
            self.protocols.append("IPv6")
            try:
                self.src_ip = packet[IPv6].src
                self.dst_ip = packet[IPv6].dst
                self.info = f"IPv6 {self.src_ip} → {self.dst_ip}"
            except:
                self.info = "IPv6 Packet"
        
        # ARP
        elif ARP in packet:
            self.protocols.append("ARP")
            self._parse_arp(packet)
            
            # ARP is often used in spoofing
            self.is_suspicious = True
            self.suspicious_reason.append("ARP packet")
        
        else:
            self.protocols.append("Unknown")
            self.info = "Unknown Packet Type"
        
        # Create summary
        suspicious_marker = "⚠️ " if self.is_suspicious else ""
        self.summary = f"{suspicious_marker}{self.timestamp.strftime('%H:%M:%S.%f')[:-3]} {self.info}"
        
        # Create hex view
        try:
            self.hex_view = self.create_hex_view(packet)
        except:
            self.hex_view = "Unable to create hex view"
    
    def _parse_application_layer(self, packet):
        """Parse application layer protocols"""
        if (packet[TCP].dport == 80 or packet[TCP].sport == 80):
            self.info = f"HTTP {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
            if Raw in packet:
                try:
                    payload = bytes(packet[Raw].load)
                    if b"HTTP" in payload[:20] or b"GET" in payload[:20] or b"POST" in payload[:20]:
                        self.protocols.append("HTTP")
                        try:
                            http_lines = payload.decode('utf-8', errors='ignore').split('\r\n')
                            if http_lines and http_lines[0]:
                                self.info = f"HTTP: {http_lines[0][:100]}"
                                
                                # Check for suspicious HTTP methods
                                if b"CONNECT" in payload[:10]:
                                    self.is_suspicious = True
                                    self.suspicious_reason.append("HTTP CONNECT method")
                        except:
                            pass
                except:
                    pass
            else:
                self.info = f"TCP {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port} {self.flags}"
        
        elif (packet[TCP].dport == 443 or packet[TCP].sport == 443):
            self.protocols.append("HTTPS")
            self.info = f"HTTPS {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
        
        elif (packet[TCP].dport == 22 or packet[TCP].sport == 22):
            self.protocols.append("SSH")
            self.info = f"SSH {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
        
        elif (packet[TCP].dport == 21 or packet[TCP].sport == 21):
            self.protocols.append("FTP")
            self.info = f"FTP {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
        
        elif (packet[TCP].dport == 25 or packet[TCP].sport == 25):
            self.protocols.append("SMTP")
            self.info = f"SMTP {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
        
        elif (packet[TCP].dport == 53 or packet[TCP].sport == 53):
            self.protocols.append("DNS")
            self.info = f"DNS(TCP) {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
        
        elif (packet[TCP].dport == 23 or packet[TCP].sport == 23):
            self.protocols.append("TELNET")
            self.info = f"TELNET {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
            self.is_suspicious = True
            self.suspicious_reason.append("Telnet (unencrypted)")
        
        elif (packet[TCP].dport == 3389 or packet[TCP].sport == 3389):
            self.protocols.append("RDP")
            self.info = f"RDP {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
        
        elif (packet[TCP].dport == 3306 or packet[TCP].sport == 3306):
            self.protocols.append("MySQL")
            self.info = f"MySQL {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
        
        elif (packet[TCP].dport == 445 or packet[TCP].sport == 445):
            self.protocols.append("SMB")
            self.info = f"SMB {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
            self.is_suspicious = True
            self.suspicious_reason.append("SMB protocol")
        
        elif (packet[TCP].dport == 139 or packet[TCP].sport == 139):
            self.protocols.append("NetBIOS")
            self.info = f"NetBIOS {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
            self.is_suspicious = True
            self.suspicious_reason.append("NetBIOS")
        
        else:
            self.info = f"TCP {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port} {self.flags}"
    
    def _parse_udp_protocols(self, packet):
        """Parse UDP protocols"""
        if (packet[UDP].dport == 53 or packet[UDP].sport == 53):
            self.protocols.append("DNS")
            self.info = f"DNS {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
        
        elif (packet[UDP].dport == 67 or packet[UDP].sport == 67 or 
              packet[UDP].dport == 68 or packet[UDP].sport == 68):
            self.protocols.append("DHCP")
            self.info = f"DHCP {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
        
        elif (packet[UDP].dport == 69 or packet[UDP].sport == 69):
            self.protocols.append("TFTP")
            self.info = f"TFTP {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
        
        elif (packet[UDP].dport == 161 or packet[UDP].sport == 161 or
              packet[UDP].dport == 162 or packet[UDP].sport == 162):
            self.protocols.append("SNMP")
            self.info = f"SNMP {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
        
        elif (packet[UDP].dport == 123 or packet[UDP].sport == 123):
            self.protocols.append("NTP")
            self.info = f"NTP {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
        
        elif (packet[UDP].dport == 5353 or packet[UDP].sport == 5353):
            self.protocols.append("mDNS")
            self.info = f"mDNS {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
        
        elif (packet[UDP].dport == 1900 or packet[UDP].sport == 1900):
            self.protocols.append("UPnP")
            self.info = f"UPnP {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
        
        else:
            self.info = f"UDP {self.src_ip}:{self.src_port} → {self.dst_ip}:{self.dst_port}"
    
    def _parse_icmp(self, packet):
        """Parse ICMP packets"""
        icmp_type = packet[ICMP].type
        icmp_code = packet[ICMP].code
        
        icmp_types = {
            0: "Echo Reply",
            3: "Destination Unreachable",
            5: "Redirect Message",
            8: "Echo Request",
            11: "Time Exceeded",
            13: "Timestamp Request",
            14: "Timestamp Reply",
            30: "Traceroute",
        }
        
        icmp_name = icmp_types.get(icmp_type, f"Type {icmp_type}")
        self.info = f"ICMP {self.src_ip} → {self.dst_ip}: {icmp_name} (Code: {icmp_code})"
    
    def _parse_arp(self, packet):
        """Parse ARP packets"""
        try:
            op = packet[ARP].op
            op_name = "Request" if op == 1 else "Reply" if op == 2 else f"Op {op}"
            self.src_ip = packet[ARP].psrc
            self.dst_ip = packet[ARP].pdst
            self.src_mac = packet[ARP].hwsrc
            self.dst_mac = packet[ARP].hwdst
            self.info = f"ARP {op_name}: {self.src_ip} ({self.src_mac}) → {self.dst_ip}"
        except:
            self.info = "ARP Packet"
    
    def get_tcp_flags(self, flags_value):
        """Convert TCP flags value to string representation"""
        flags = []
        if flags_value & 0x01:  # FIN
            flags.append("FIN")
        if flags_value & 0x02:  # SYN
            flags.append("SYN")
        if flags_value & 0x04:  # RST
            flags.append("RST")
        if flags_value & 0x08:  # PSH
            flags.append("PSH")
        if flags_value & 0x10:  # ACK
            flags.append("ACK")
        if flags_value & 0x20:  # URG
            flags.append("URG")
        if flags_value & 0x40:  # ECE
            flags.append("ECE")
        if flags_value & 0x80:  # CWR
            flags.append("CWR")
        return "[{}]".format(" ".join(flags)) if flags else ""

    def create_hex_view(self, packet):
        """Create hex/ASCII view of packet"""
        hex_str = ""
        ascii_str = ""
        
        try:
            raw_bytes = bytes(packet)
        except:
            return "Unable to get raw bytes"
        
        if not raw_bytes:
            return "Empty packet"
        
        for i in range(0, len(raw_bytes), 16):
            hex_portion = raw_bytes[i:i+16]
            hex_line = " ".join(f"{b:02x}" for b in hex_portion)
            
            ascii_line = ""
            for b in hex_portion:
                if 32 <= b <= 126:
                    ascii_line += chr(b)
                else:
                    ascii_line += "."
            
            hex_line = hex_line.ljust(47)
            hex_str += f"{i:04x}  {hex_line}  {ascii_line}\n"
        
        return hex_str

class SecurityAlertWidget(QWidget):
    """Widget to display security alerts in real-time"""
    
    alert_acknowledged = pyqtSignal(int)
    
    def __init__(self):
        super().__init__()
        self.alerts = []
        self.init_ui()
        
    def init_ui(self):
        layout = QVBoxLayout()
        layout.setContentsMargins(0, 0, 0, 0)
        
        # Header
        header = QLabel("🔔 Security Alerts")
        header.setStyleSheet("""
            QLabel {
                background-color: #c0392b;
                color: white;
                font-weight: bold;
                padding: 8px;
                border-top-left-radius: 4px;
                border-top-right-radius: 4px;
            }
        """)
        layout.addWidget(header)
        
        # Alerts list
        self.alert_list = QListWidget()
        self.alert_list.setStyleSheet("""
            QListWidget {
                background-color: #2c3e50;
                border: 1px solid #c0392b;
                border-bottom-left-radius: 4px;
                border-bottom-right-radius: 4px;
                font-family: monospace;
            }
            QListWidget::item {
                padding: 5px;
                border-bottom: 1px solid #34495e;
                color: #ecf0f1;
            }
            QListWidget::item:selected {
                background-color: #3498db;
            }
        """)
        layout.addWidget(self.alert_list)
        
        # Alert counter
        self.counter_label = QLabel("0 active alerts")
        self.counter_label.setStyleSheet("""
            QLabel {
                color: #ecf0f1;
                padding: 5px;
                font-size: 10px;
            }
        """)
        layout.addWidget(self.counter_label)
        
        self.setLayout(layout)
    
    def add_alert(self, alert):
        """Add a new security alert"""
        self.alerts.append(alert)
        
        # Color code by severity
        severity_colors = {
            "Low": "#f1c40f",
            "Medium": "#e67e22",
            "High": "#e74c3c",
            "Critical": "#c0392b"
        }
        
        color = severity_colors.get(alert.severity, "#95a5a6")
        
        # Create alert item
        time_str = alert.timestamp.strftime("%H:%M:%S")
        item_text = f"[{time_str}] {alert.alert_type} - {alert.description[:80]}"
        
        item = QListWidgetItem(item_text)
        item.setForeground(QColor(color))
        item.setData(Qt.UserRole, len(self.alerts) - 1)
        
        self.alert_list.insertItem(0, item)  # Insert at top
        
        # Limit display to 100 alerts
        while self.alert_list.count() > 100:
            self.alert_list.takeItem(self.alert_list.count() - 1)
        
        self.update_counter()
    
    def update_counter(self):
        """Update alert counter"""
        unacknowledged = sum(1 for a in self.alerts if not a.acknowledged)
        self.counter_label.setText(f"{unacknowledged} active alerts")

class PacketSnifferGUI(QMainWindow):
    """Main GUI window - Wireshark-like interface with security alerts"""
    
    def __init__(self):
        super().__init__()
        
        # Check if we're on Linux for full functionality, but allow Windows with limited features
        self.is_linux = check_linux()
        
        if not SCAPY_AVAILABLE or not PYQT_AVAILABLE:
            print("Missing dependencies. Run with --install flag first.")
            sys.exit(1)
        
        self.capture_thread = None
        self.packets = deque(maxlen=100000)  # Circular buffer like Wireshark
        self.filtered_packets = []
        self.current_filter = ""
        self.capture_running = False
        self.packet_counter = 0
        self.last_update_time = time.time()
        self.update_interval = 0.1  # Update UI every 100ms
        self.packet_buffer = []  # Buffer packets before adding to table
        self.auto_scroll = True
        self.capture_start_time = None
        
        # Performance optimization
        self.protocol_colors = {}
        self.init_protocol_colors()
        
        # Security alerts
        self.security_alerts = []
        
        # Check for admin/root privileges
        if os.name == 'nt':  # Windows
            import ctypes
            self.is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:  # Linux/Mac
            self.is_admin = (os.geteuid() == 0)
        
        self.init_ui()
        self.load_interfaces()
    
    def init_protocol_colors(self):
        """Initialize protocol colors for performance"""
        self.protocol_colors = {
            "TCP": QColor(52, 152, 219, 100),  # Blue
            "UDP": QColor(155, 89, 182, 100),   # Purple
            "HTTP": QColor(46, 204, 113, 100),  # Green
            "HTTPS": QColor(39, 174, 96, 100),  # Dark Green
            "DNS": QColor(241, 196, 15, 100),   # Yellow
            "DHCP": QColor(230, 126, 34, 100),  # Orange
            "ARP": QColor(231, 76, 60, 100),    # Red
            "ICMP": QColor(149, 165, 166, 100), # Gray
            "SSH": QColor(22, 160, 133, 100),   # Turquoise
            "FTP": QColor(243, 156, 18, 100),   # Gold
            "SMTP": QColor(192, 57, 43, 100),   # Dark Red
            "TELNET": QColor(142, 68, 173, 100), # Purple
            "RDP": QColor(41, 128, 185, 100),   # Blue
            "MySQL": QColor(211, 84, 0, 100),   # Orange-Red
            "SNMP": QColor(125, 60, 152, 100),  # Dark Purple
            "NTP": QColor(26, 188, 156, 100),   # Green-Blue
            "TFTP": QColor(52, 152, 219, 100),  # Light Blue
            "IP": QColor(100, 100, 100, 80),    # Dark Gray
            "IPv6": QColor(100, 100, 100, 80),  # Dark Gray
            "Ethernet": QColor(80, 80, 80, 80), # Gray
            "SMB": QColor(192, 57, 43, 150),    # Dark Red
            "NetBIOS": QColor(142, 68, 173, 150), # Purple
        }
    
    def init_ui(self):
        """Initialize the user interface - Wireshark-like with security panel"""
        self.setWindowTitle("PacketSniffer Pro - Real-time Network Analyzer with Security Alerts")
        self.setGeometry(100, 100, 1600, 900)
        
        # Set application icon and style
        self.setWindowIcon(self.style().standardIcon(QStyle.SP_ComputerIcon))
        
        # Create central widget and main layout
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QHBoxLayout(central_widget)
        main_layout.setContentsMargins(3, 3, 3, 3)
        main_layout.setSpacing(3)
        
        # Left panel (main content)
        left_panel = QWidget()
        left_layout = QVBoxLayout(left_panel)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(3)
        
        # Create menu bar
        self.create_menu_bar()
        
        # Create toolbar (custom styled)
        self.create_toolbar()
        
        # Create filter toolbar
        self.create_filter_bar()
        
        # Create status bar
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("Ready - Click Start to begin capture")
        
        # Create packet list (top section)
        self.create_packet_list()
        
        # Create details panel (bottom section)
        self.create_details_panel()
        
        left_layout.addWidget(self.packet_table, 2)
        left_layout.addWidget(self.create_details_panel(), 1)
        
        # Right panel (security alerts)
        right_panel = QWidget()
        right_panel.setMaximumWidth(400)
        right_layout = QVBoxLayout(right_panel)
        right_layout.setContentsMargins(0, 0, 0, 0)
        
        # Security alerts widget
        self.alert_widget = SecurityAlertWidget()
        right_layout.addWidget(self.alert_widget)
        
        # Quick stats
        self.stats_widget = self.create_stats_widget()
        right_layout.addWidget(self.stats_widget)
        
        # Add panels to main layout
        main_layout.addWidget(left_panel, 3)
        main_layout.addWidget(right_panel, 1)
        
        # Apply Wireshark-like theme
        self.apply_wireshark_theme()
        
        # Setup update timer for real-time display
        self.update_timer = QTimer()
        self.update_timer.timeout.connect(self.update_ui)
        self.update_timer.start(100)  # Update every 100ms
        
        # Update status
        if self.is_admin:
            self.status_bar.showMessage("Ready - Running with administrator privileges")
        else:
            self.status_bar.showMessage("Ready - Limited access (run with admin/root for full features)")
    
    def create_menu_bar(self):
        """Create menu bar"""
        menubar = self.menuBar()
        menubar.setStyleSheet("""
            QMenuBar {
                background-color: #2c3e50;
                color: white;
                border-bottom: 1px solid #1a2632;
            }
            QMenuBar::item {
                background-color: transparent;
                padding: 4px 10px;
            }
            QMenuBar::item:selected {
                background-color: #34495e;
            }
            QMenu {
                background-color: #2c3e50;
                color: white;
                border: 1px solid #1a2632;
            }
            QMenu::item:selected {
                background-color: #3498db;
            }
        """)
        
        # File menu
        file_menu = menubar.addMenu("File")
        
        open_action = QAction("Open...", self)
        open_action.setShortcut("Ctrl+O")
        open_action.triggered.connect(self.load_capture)
        file_menu.addAction(open_action)
        
        save_action = QAction("Save As...", self)
        save_action.setShortcut("Ctrl+S")
        save_action.triggered.connect(self.save_capture)
        file_menu.addAction(save_action)
        
        file_menu.addSeparator()
        
        export_action = QAction("Export Packets...", self)
        export_action.triggered.connect(self.export_packets)
        file_menu.addAction(export_action)
        
        file_menu.addSeparator()
        
        quit_action = QAction("Quit", self)
        quit_action.setShortcut("Ctrl+Q")
        quit_action.triggered.connect(self.close)
        file_menu.addAction(quit_action)
        
        # Edit menu
        edit_menu = menubar.addMenu("Edit")
        
        copy_action = QAction("Copy", self)
        copy_action.setShortcut("Ctrl+C")
        copy_action.triggered.connect(self.copy_selected)
        edit_menu.addAction(copy_action)
        
        find_action = QAction("Find Packet...", self)
        find_action.setShortcut("Ctrl+F")
        find_action.triggered.connect(self.find_packet)
        edit_menu.addAction(find_action)
        
        # View menu
        view_menu = menubar.addMenu("View")
        
        zoom_in_action = QAction("Zoom In", self)
        zoom_in_action.setShortcut("Ctrl++")
        zoom_in_action.triggered.connect(self.zoom_in)
        view_menu.addAction(zoom_in_action)
        
        zoom_out_action = QAction("Zoom Out", self)
        zoom_out_action.setShortcut("Ctrl+-")
        zoom_out_action.triggered.connect(self.zoom_out)
        view_menu.addAction(zoom_out_action)
        
        view_menu.addSeparator()
        
        self.auto_scroll_action = QAction("Auto Scroll", self)
        self.auto_scroll_action.setCheckable(True)
        self.auto_scroll_action.setChecked(True)
        self.auto_scroll_action.triggered.connect(self.toggle_auto_scroll)
        view_menu.addAction(self.auto_scroll_action)
        
        # Capture menu
        capture_menu = menubar.addMenu("Capture")
        
        self.menu_start_action = QAction("Start", self)
        self.menu_start_action.setShortcut("Ctrl+E")
        self.menu_start_action.triggered.connect(self.start_capture)
        capture_menu.addAction(self.menu_start_action)
        
        self.menu_stop_action = QAction("Stop", self)
        self.menu_stop_action.setShortcut("Ctrl+K")
        self.menu_stop_action.triggered.connect(self.stop_capture)
        self.menu_stop_action.setEnabled(False)
        capture_menu.addAction(self.menu_stop_action)
        
        capture_menu.addSeparator()
        
        options_action = QAction("Options...", self)
        options_action.triggered.connect(self.capture_options)
        capture_menu.addAction(options_action)
        
        # Security menu
        security_menu = menubar.addMenu("Security")
        
        view_alerts_action = QAction("View All Alerts", self)
        view_alerts_action.triggered.connect(self.show_all_alerts)
        security_menu.addAction(view_alerts_action)
        
        clear_alerts_action = QAction("Clear Acknowledged", self)
        clear_alerts_action.triggered.connect(self.clear_acknowledged_alerts)
        security_menu.addAction(clear_alerts_action)
        
        security_menu.addSeparator()
        
        export_alerts_action = QAction("Export Alerts", self)
        export_alerts_action.triggered.connect(self.export_alerts)
        security_menu.addAction(export_alerts_action)
        
        # Statistics menu
        stats_menu = menubar.addMenu("Statistics")
        
        protocol_stats_action = QAction("Protocol Hierarchy", self)
        protocol_stats_action.triggered.connect(self.show_protocol_stats)
        stats_menu.addAction(protocol_stats_action)
        
        endpoint_stats_action = QAction("Endpoints", self)
        endpoint_stats_action.triggered.connect(self.show_endpoint_stats)
        stats_menu.addAction(endpoint_stats_action)
        
        security_stats_action = QAction("Security Statistics", self)
        security_stats_action.triggered.connect(self.show_security_stats)
        stats_menu.addAction(security_stats_action)
        
        # Tools menu
        tools_menu = menubar.addMenu("Tools")
        
        follow_stream_action = QAction("Follow TCP Stream", self)
        follow_stream_action.triggered.connect(self.follow_tcp_stream)
        tools_menu.addAction(follow_stream_action)
        
        decode_as_action = QAction("Decode As...", self)
        decode_as_action.triggered.connect(self.decode_as)
        tools_menu.addAction(decode_as_action)
        
        # Help menu
        help_menu = menubar.addMenu("Help")
        
        about_action = QAction("About", self)
        about_action.triggered.connect(self.show_about)
        help_menu.addAction(about_action)
    
    def create_toolbar(self):
        """Create main toolbar with start/stop buttons"""
        toolbar = QToolBar("Main")
        toolbar.setIconSize(QSize(24, 24))
        toolbar.setMovable(False)
        toolbar.setStyleSheet("""
            QToolBar {
                background-color: #34495e;
                border: none;
                padding: 4px;
                spacing: 4px;
            }
            QToolButton {
                background-color: transparent;
                border: none;
                border-radius: 3px;
                padding: 4px;
            }
            QToolButton:hover {
                background-color: #3d566e;
            }
            QToolButton:pressed {
                background-color: #2c3e50;
            }
            QLabel {
                color: white;
                padding: 0 5px;
            }
            QComboBox {
                background-color: #2c3e50;
                color: white;
                border: 1px solid #1a2632;
                border-radius: 3px;
                padding: 4px;
                min-width: 150px;
            }
            QComboBox::drop-down {
                border: none;
            }
            QComboBox::down-arrow {
                image: none;
                border-left: 5px solid transparent;
                border-right: 5px solid transparent;
                border-top: 5px solid white;
                width: 0;
                height: 0;
            }
        """)
        
        self.addToolBar(toolbar)
        
        # Start button with green styling
        self.start_btn = QToolButton()
        self.start_btn.setIcon(self.style().standardIcon(QStyle.SP_MediaPlay))
        self.start_btn.setToolTip("Start Capture (Ctrl+E)")
        self.start_btn.setStyleSheet("""
            QToolButton {
                background-color: #27ae60;
                border-radius: 3px;
                padding: 6px;
            }
            QToolButton:hover {
                background-color: #2ecc71;
            }
            QToolButton:pressed {
                background-color: #229954;
            }
            QToolButton:disabled {
                background-color: #7f8c8d;
            }
        """)
        self.start_btn.clicked.connect(self.start_capture)
        toolbar.addWidget(self.start_btn)
        
        # Stop button with red styling
        self.stop_btn = QToolButton()
        self.stop_btn.setIcon(self.style().standardIcon(QStyle.SP_MediaStop))
        self.stop_btn.setToolTip("Stop Capture (Ctrl+K)")
        self.stop_btn.setStyleSheet("""
            QToolButton {
                background-color: #c0392b;
                border-radius: 3px;
                padding: 6px;
            }
            QToolButton:hover {
                background-color: #e74c3c;
            }
            QToolButton:pressed {
                background-color: #a93226;
            }
            QToolButton:disabled {
                background-color: #7f8c8d;
            }
        """)
        self.stop_btn.clicked.connect(self.stop_capture)
        self.stop_btn.setEnabled(False)
        toolbar.addWidget(self.stop_btn)
        
        toolbar.addSeparator()
        
        # Interface selector
        toolbar.addWidget(QLabel("Interface:"))
        self.interface_combo = QComboBox()
        self.interface_combo.setMinimumWidth(200)
        self.interface_combo.setToolTip("Select capture interface")
        toolbar.addWidget(self.interface_combo)
    
    def create_filter_bar(self):
        """Create filter toolbar"""
        filter_toolbar = QToolBar("Filter")
        filter_toolbar.setMovable(False)
        filter_toolbar.setStyleSheet("""
            QToolBar {
                background-color: #2c3e50;
                border: none;
                border-top: 1px solid #1a2632;
                padding: 4px;
            }
            QLabel {
                color: white;
                font-weight: bold;
            }
            QLineEdit {
                background-color: #34495e;
                color: white;
                border: 1px solid #1a2632;
                border-radius: 3px;
                padding: 5px;
                font-family: monospace;
            }
            QLineEdit:focus {
                border: 1px solid #3498db;
            }
            QPushButton {
                background-color: #3498db;
                color: white;
                border: none;
                border-radius: 3px;
                padding: 5px 10px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #5dade2;
            }
            QPushButton:pressed {
                background-color: #2c81ba;
            }
            QPushButton#clearButton {
                background-color: #7f8c8d;
            }
            QPushButton#clearButton:hover {
                background-color: #95a5a6;
            }
        """)
        
        self.addToolBar(filter_toolbar)
        
        filter_toolbar.addWidget(QLabel("Filter:"))
        
        self.filter_input = QLineEdit()
        self.filter_input.setMinimumWidth(400)
        self.filter_input.setPlaceholderText("Capture filter (e.g., tcp, udp, port 80, host 192.168.1.1)")
        self.filter_input.returnPressed.connect(self.apply_capture_filter)
        filter_toolbar.addWidget(self.filter_input)
        
        apply_filter_btn = QPushButton("Apply")
        apply_filter_btn.clicked.connect(self.apply_capture_filter)
        filter_toolbar.addWidget(apply_filter_btn)
        
        clear_filter_btn = QPushButton("Clear")
        clear_filter_btn.setObjectName("clearButton")
        clear_filter_btn.clicked.connect(self.clear_capture_filter)
        filter_toolbar.addWidget(clear_filter_btn)
        
        filter_toolbar.addSeparator()
        
        # Capture stats with nice styling
        self.stats_label = QLabel("Packets: 0")
        self.stats_label.setStyleSheet("""
            QLabel {
                color: #3498db;
                font-weight: bold;
                padding: 0 10px;
                background-color: #1a2632;
                border-radius: 3px;
                padding: 5px 10px;
            }
        """)
        filter_toolbar.addWidget(self.stats_label)
    
    def create_packet_list(self):
        """Create packet list table with Wireshark-like styling"""
        self.packet_table = QTableWidget()
        self.packet_table.setColumnCount(8)
        self.packet_table.setHorizontalHeaderLabels([
            "⚠️", "No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"
        ])
        
        # Styling
        self.packet_table.setSelectionBehavior(QTableView.SelectRows)
        self.packet_table.setAlternatingRowColors(True)
        self.packet_table.setShowGrid(True)
        self.packet_table.setGridStyle(Qt.DotLine)
        self.packet_table.verticalHeader().setVisible(False)
        self.packet_table.setSortingEnabled(False)
        
        # Set header styling
        header = self.packet_table.horizontalHeader()
        header.setStyleSheet("""
            QHeaderView::section {
                background-color: #34495e;
                color: white;
                padding: 6px;
                border: 1px solid #1a2632;
                font-weight: bold;
            }
        """)
        
        # Column widths
        self.packet_table.setColumnWidth(0, 30)   # Alert
        self.packet_table.setColumnWidth(1, 60)   # No.
        self.packet_table.setColumnWidth(2, 100)  # Time
        self.packet_table.setColumnWidth(3, 150)  # Source
        self.packet_table.setColumnWidth(4, 150)  # Destination
        self.packet_table.setColumnWidth(5, 80)   # Protocol
        self.packet_table.setColumnWidth(6, 70)   # Length
        self.packet_table.horizontalHeader().setStretchLastSection(True)  # Info
        
        # Connect signals
        self.packet_table.itemSelectionChanged.connect(self.on_packet_selected)
    
    def create_details_panel(self):
        """Create packet details panel with tabs"""
        # Create splitter for details
        splitter = QSplitter(Qt.Vertical)
        
        # Protocol details tree
        self.detail_tree = QTreeWidget()
        self.detail_tree.setHeaderLabels(["Protocol", "Value"])
        self.detail_tree.setAlternatingRowColors(True)
        self.detail_tree.setStyleSheet("""
            QTreeWidget {
                background-color: white;
                alternate-background-color: #f5f5f5;
                border: 1px solid #bdc3c7;
                font-family: monospace;
                font-size: 11px;
            }
            QTreeWidget::item {
                padding: 3px;
            }
            QTreeWidget::item:selected {
                background-color: #3498db;
                color: white;
            }
        """)
        
        # Hex view
        self.hex_text = QTextEdit()
        self.hex_text.setFont(QFont("Courier New", 10))
        self.hex_text.setReadOnly(True)
        self.hex_text.setStyleSheet("""
            QTextEdit {
                background-color: #2c3e50;
                color: #ecf0f1;
                border: 1px solid #1a2632;
                font-family: "Courier New", monospace;
                font-size: 11px;
            }
        """)
        
        # Security analysis tab
        self.security_text = QTextEdit()
        self.security_text.setFont(QFont("Courier New", 10))
        self.security_text.setReadOnly(True)
        self.security_text.setStyleSheet("""
            QTextEdit {
                background-color: #2c3e50;
                color: #e74c3c;
                border: 1px solid #c0392b;
                font-family: "Courier New", monospace;
                font-size: 11px;
                font-weight: bold;
            }
        """)
        
        # Create tab widget
        details_tabs = QTabWidget()
        details_tabs.setStyleSheet("""
            QTabWidget::pane {
                border: 1px solid #bdc3c7;
                background-color: white;
            }
            QTabBar::tab {
                background-color: #ecf0f1;
                padding: 6px 12px;
                margin-right: 2px;
                border: 1px solid #bdc3c7;
                border-bottom: none;
                border-top-left-radius: 4px;
                border-top-right-radius: 4px;
            }
            QTabBar::tab:selected {
                background-color: white;
                font-weight: bold;
                border-bottom: 1px solid white;
            }
            QTabBar::tab:hover:!selected {
                background-color: #d5dbdb;
            }
        """)
        
        details_tabs.addTab(self.detail_tree, "Packet Details")
        details_tabs.addTab(self.hex_text, "Hex Dump")
        details_tabs.addTab(self.security_text, "Security Analysis")
        
        # Add raw view tab
        self.raw_text = QTextEdit()
        self.raw_text.setFont(QFont("Courier New", 10))
        self.raw_text.setReadOnly(True)
        self.raw_text.setStyleSheet("""
            QTextEdit {
                background-color: #2c3e50;
                color: #ecf0f1;
                border: 1px solid #1a2632;
                font-family: "Courier New", monospace;
                font-size: 11px;
            }
        """)
        details_tabs.addTab(self.raw_text, "Raw")
        
        splitter.addWidget(details_tabs)
        splitter.setSizes([300, 200])
        
        return splitter
    
    def create_stats_widget(self):
        """Create quick statistics widget"""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(0, 10, 0, 0)
        
        # Stats header
        header = QLabel("📊 Quick Stats")
        header.setStyleSheet("""
            QLabel {
                background-color: #34495e;
                color: white;
                font-weight: bold;
                padding: 8px;
                border-radius: 4px;
            }
        """)
        layout.addWidget(header)
        
        # Stats content
        self.quick_stats = QTextEdit()
        self.quick_stats.setReadOnly(True)
        self.quick_stats.setMaximumHeight(150)
        self.quick_stats.setStyleSheet("""
            QTextEdit {
                background-color: #2c3e50;
                color: #ecf0f1;
                border: 1px solid #34495e;
                border-radius: 4px;
                font-family: monospace;
                font-size: 10px;
            }
        """)
        layout.addWidget(self.quick_stats)
        
        # Alert threshold settings
        threshold_btn = QPushButton("Configure Alerts")
        threshold_btn.clicked.connect(self.configure_alerts)
        threshold_btn.setStyleSheet("""
            QPushButton {
                background-color: #3498db;
                color: white;
                border: none;
                padding: 5px;
                border-radius: 3px;
            }
            QPushButton:hover {
                background-color: #5dade2;
            }
        """)
        layout.addWidget(threshold_btn)
        
        return widget
    
    def load_interfaces(self):
        """Load available network interfaces"""
        try:
            interfaces = scapy.get_if_list()
            self.interface_combo.clear()
            
            if interfaces:
                for iface in interfaces:
                    self.interface_combo.addItem(str(iface))
            else:
                self.interface_combo.addItem("any")
        except Exception as e:
            print(f"Error loading interfaces: {e}")
            self.interface_combo.addItem("any")
    
    def start_capture(self):
        """Start packet capture"""
        if self.capture_running:
            return
        
        # Check admin/root privileges
        if not self.is_admin:
            reply = QMessageBox.question(
                self, "Administrator Privileges Required",
                "Packet capture requires administrator/root privileges.\n"
                "Continue with limited functionality?",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.Yes
            )
            
            if reply == QMessageBox.No:
                return
        
        # Get interface and filter
        iface = self.interface_combo.currentText()
        if iface == "any" or not iface:
            iface = None
        
        filter_expr = self.filter_input.text().strip()
        
        # Validate filter
        if filter_expr:
            try:
                scapy.conf.L2listen(filter=filter_expr)
            except Exception as e:
                QMessageBox.warning(self, "Invalid Filter", f"Invalid filter expression:\n{str(e)}")
                return
        
        # Clear previous capture if any
        self.packets.clear()
        self.filtered_packets = []
        self.packet_table.setRowCount(0)
        self.packet_counter = 0
        self.capture_start_time = time.time()
        
        # Clear security alerts
        self.security_alerts = []
        self.alert_widget.alerts = []
        self.alert_widget.alert_list.clear()
        self.alert_widget.update_counter()
        
        # Start capture thread
        self.capture_thread = RealTimeCaptureThread(filter_expr, iface)
        self.capture_thread.packet_received.connect(self.add_packet_to_buffer)
        self.capture_thread.capture_status.connect(self.update_status)
        self.capture_thread.error_occurred.connect(self.show_error)
        self.capture_thread.packet_count.connect(self.update_packet_count)
        self.capture_thread.capture_started.connect(self.on_capture_started)
        self.capture_thread.capture_stopped.connect(self.on_capture_stopped)
        self.capture_thread.security_alert.connect(self.add_security_alert)  # Connect security alert signal
        self.capture_thread.start()
        
        self.capture_running = True
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.menu_start_action.setEnabled(False)
        self.menu_stop_action.setEnabled(True)
        
        self.status_bar.showMessage(f"Capturing on {iface if iface else 'all interfaces'}...")
    
    def stop_capture(self):
        """Stop packet capture"""
        if self.capture_thread and self.capture_running:
            self.capture_thread.stop()
            self.capture_thread.wait(2000)
            self.capture_running = False
            self.start_btn.setEnabled(True)
            self.stop_btn.setEnabled(False)
            self.menu_start_action.setEnabled(True)
            self.menu_stop_action.setEnabled(False)
            self.status_bar.showMessage(f"Capture stopped. Captured {len(self.packets)} packets.")
    
    def on_capture_started(self):
        """Handle capture started"""
        self.capture_running = True
    
    def on_capture_stopped(self):
        """Handle capture stopped"""
        self.capture_running = False
    
    def add_packet_to_buffer(self, packet):
        """Add packet to buffer for batch processing"""
        try:
            packet_info = PacketInfo(packet)
            self.packets.append(packet_info)
            self.packet_buffer.append(packet_info)
            
            # Update filtered packets if filter is active
            if self.current_filter:
                if self.packet_matches_filter(packet_info, self.current_filter):
                    self.filtered_packets.append(packet_info)
            
            # Update quick stats
            self.update_quick_stats()
            
        except Exception as e:
            print(f"Error processing packet: {e}")
    
    def add_security_alert(self, alert):
        """Add security alert from capture thread"""
        self.security_alerts.append(alert)
        self.alert_widget.add_alert(alert)
        
        # Flash taskbar if critical alert
        if alert.severity in ["High", "Critical"]:
            QApplication.alert(self, 3000)
    
    def update_ui(self):
        """Update UI with buffered packets (called by timer)"""
        if not self.packet_buffer:
            return
        
        current_time = time.time()
        if current_time - self.last_update_time < self.update_interval:
            return
        
        self.last_update_time = current_time
        
        # Process buffered packets
        packets_to_add = self.packet_buffer[:100]  # Add max 100 packets per update
        self.packet_buffer = self.packet_buffer[100:] if len(self.packet_buffer) > 100 else []
        
        if self.current_filter:
            # Show filtered packets
            start_row = self.packet_table.rowCount()
            for i, packet_info in enumerate(packets_to_add):
                if self.packet_matches_filter(packet_info, self.current_filter):
                    row = start_row + i
                    self.add_packet_to_table(packet_info, row)
        else:
            # Show all packets
            start_row = self.packet_table.rowCount()
            for i, packet_info in enumerate(packets_to_add):
                row = start_row + i
                self.add_packet_to_table(packet_info, row)
        
        # Auto-scroll if enabled
        if self.auto_scroll and self.packet_table.rowCount() > 0:
            self.packet_table.scrollToBottom()
    
    def add_packet_to_table(self, packet_info, row_num):
        """Add packet to table"""
        try:
            self.packet_table.insertRow(row_num)
            
            # Alert indicator
            alert_item = QTableWidgetItem("⚠️" if packet_info.is_suspicious else "")
            alert_item.setTextAlignment(Qt.AlignCenter)
            alert_item.setFlags(alert_item.flags() & ~Qt.ItemIsEditable)
            
            # Create other items
            items = [
                alert_item,
                QTableWidgetItem(str(row_num + 1)),
                QTableWidgetItem(packet_info.timestamp.strftime("%H:%M:%S.%f")[:-3]),
                QTableWidgetItem(f"{packet_info.src_ip}:{packet_info.src_port}" 
                               if packet_info.src_port else packet_info.src_ip),
                QTableWidgetItem(f"{packet_info.dst_ip}:{packet_info.dst_port}" 
                               if packet_info.dst_port else packet_info.dst_ip),
                QTableWidgetItem(packet_info.protocols[-1] if packet_info.protocols else "Unknown"),
                QTableWidgetItem(str(packet_info.length)),
                QTableWidgetItem(packet_info.info[:200])  # Limit info length
            ]
            
            # Color code by protocol
            color = self.get_protocol_color(packet_info.protocols)
            for item in items[1:]:  # Skip alert indicator for coloring
                if packet_info.is_suspicious:
                    # Highlight suspicious packets
                    item.setBackground(QColor(231, 76, 60, 150))  # Red tint
                    item.setForeground(QColor("#ffffff"))
                else:
                    item.setBackground(color)
                    item.setForeground(QColor("#000000") if color.lightness() > 128 else QColor("#ffffff"))
                item.setFlags(item.flags() & ~Qt.ItemIsEditable)
            
            # Center align number and length
            items[1].setTextAlignment(Qt.AlignCenter)  # No.
            items[6].setTextAlignment(Qt.AlignCenter)  # Length
            
            # Add to table
            for col, item in enumerate(items):
                self.packet_table.setItem(row_num, col, item)
                
        except Exception as e:
            print(f"Error adding packet to table: {e}")
    
    def get_protocol_color(self, protocols):
        """Get color for protocol"""
        for proto in reversed(protocols):  # Check from most specific to least
            if proto in self.protocol_colors:
                return self.protocol_colors[proto]
        return QColor(100, 100, 100, 80)  # Default gray
    
    def on_packet_selected(self):
        """Handle packet selection"""
        selected = self.packet_table.selectedItems()
        if not selected:
            return
        
        row = selected[0].row()
        packet_list = self.filtered_packets if self.current_filter else list(self.packets)
        if row < len(packet_list):
            self.display_packet_details(packet_list[row])
    
    def display_packet_details(self, packet_info):
        """Display packet details"""
        # Clear previous
        self.detail_tree.clear()
        
        try:
            # Create tree items
            root = QTreeWidgetItem(self.detail_tree)
            root.setText(0, "Frame")
            root.setText(1, f"{packet_info.length} bytes on wire")
            
            # Frame details
            frame_item = QTreeWidgetItem(root)
            frame_item.setText(0, "Arrival Time")
            frame_item.setText(1, packet_info.timestamp.strftime("%Y-%m-%d %H:%M:%S.%f"))
            
            frame_len = QTreeWidgetItem(root)
            frame_len.setText(0, "Frame Length")
            frame_len.setText(1, f"{packet_info.length} bytes")
            
            # Ethernet layer
            if packet_info.src_mac or packet_info.dst_mac:
                eth_item = QTreeWidgetItem(root)
                eth_item.setText(0, "Ethernet II")
                
                if packet_info.src_mac:
                    src_item = QTreeWidgetItem(eth_item)
                    src_item.setText(0, "Source")
                    src_item.setText(1, packet_info.src_mac)
                
                if packet_info.dst_mac:
                    dst_item = QTreeWidgetItem(eth_item)
                    dst_item.setText(0, "Destination")
                    dst_item.setText(1, packet_info.dst_mac)
            
            # IP layer
            if packet_info.src_ip:
                ip_item = QTreeWidgetItem(root)
                ip_item.setText(0, "Internet Protocol Version 4" if "IP" in packet_info.protocols 
                               else "Internet Protocol Version 6")
                
                src_ip_item = QTreeWidgetItem(ip_item)
                src_ip_item.setText(0, "Source Address")
                src_ip_item.setText(1, packet_info.src_ip)
                
                dst_ip_item = QTreeWidgetItem(ip_item)
                dst_ip_item.setText(0, "Destination Address")
                dst_ip_item.setText(1, packet_info.dst_ip)
                
                if packet_info.ttl:
                    ttl_item = QTreeWidgetItem(ip_item)
                    ttl_item.setText(0, "Time to Live")
                    ttl_item.setText(1, str(packet_info.ttl))
            
            # Transport layer
            if packet_info.src_port:
                transport_item = QTreeWidgetItem(root)
                transport_item.setText(0, "Transmission Control Protocol" if "TCP" in packet_info.protocols
                                      else "User Datagram Protocol")
                
                src_port_item = QTreeWidgetItem(transport_item)
                src_port_item.setText(0, "Source Port")
                src_port_item.setText(1, packet_info.src_port)
                
                dst_port_item = QTreeWidgetItem(transport_item)
                dst_port_item.setText(0, "Destination Port")
                dst_port_item.setText(1, packet_info.dst_port)
                
                if packet_info.flags and "TCP" in packet_info.protocols:
                    flags_item = QTreeWidgetItem(transport_item)
                    flags_item.setText(0, "Flags")
                    flags_item.setText(1, packet_info.flags)
            
            # Expand all
            self.detail_tree.expandAll()
            
            # Update hex view
            self.hex_text.setText(packet_info.hex_view)
            
            # Update security analysis
            if packet_info.is_suspicious:
                security_text = "⚠️ SUSPICIOUS PACKET DETECTED ⚠️\n\n"
                security_text += f"Reasons:\n"
                for reason in packet_info.suspicious_reason:
                    security_text += f"  • {reason}\n"
                security_text += "\nThis packet may indicate:\n"
                security_text += "  • Network reconnaissance\n"
                security_text += "  • Attack attempt\n"
                security_text += "  • Misconfiguration\n"
                security_text += "  • Malicious activity\n"
                
                # Add specific recommendations
                if "ARP" in packet_info.protocols:
                    security_text += "\n⚠️ ARP packets can be used for ARP spoofing attacks!"
                if "ICMP" in packet_info.protocols:
                    security_text += "\n⚠️ ICMP can be used for network mapping and DoS attacks!"
                if "TELNET" in packet_info.protocols:
                    security_text += "\n⚠️ Telnet is unencrypted - credentials can be intercepted!"
                if "SMB" in packet_info.protocols:
                    security_text += "\n⚠️ SMB is often targeted by ransomware and exploits!"
                if packet_info.flags and "SYN" in packet_info.flags and "ACK" not in packet_info.flags:
                    security_text += "\n⚠️ SYN-only packets may indicate port scanning!"
                if packet_info.ttl == 0:
                    security_text += "\n⚠️ TTL=0 is highly unusual and may indicate attack!"
            else:
                security_text = "No suspicious activity detected in this packet.\n\n"
                security_text += "This appears to be normal network traffic."
            
            self.security_text.setText(security_text)
            
            # Update raw view
            self.raw_text.setText(str(packet_info.packet))
            
        except Exception as e:
            print(f"Error displaying packet details: {e}")
    
    def update_quick_stats(self):
        """Update quick statistics widget"""
        if not self.packets:
            return
        
        stats_text = f"Total Packets: {len(self.packets)}\n"
        stats_text += f"Suspicious: {sum(1 for p in self.packets if p.is_suspicious)}\n"
        stats_text += f"Alerts: {len(self.security_alerts)}\n\n"
        
        # Protocol counts
        protocols = defaultdict(int)
        for p in list(self.packets)[-100:]:  # Last 100 packets
            for proto in p.protocols:
                protocols[proto] += 1
        
        stats_text += "Recent Protocols:\n"
        for proto, count in sorted(protocols.items(), key=lambda x: x[1], reverse=True)[:5]:
            stats_text += f"  {proto}: {count}\n"
        
        self.quick_stats.setText(stats_text)
    
    def apply_capture_filter(self):
        """Apply capture filter"""
        filter_expr = self.filter_input.text().strip()
        self.current_filter = filter_expr
        
        if filter_expr:
            try:
                # Validate filter
                scapy.conf.L2listen(filter=filter_expr)
                
                # Re-filter all packets
                self.filtered_packets = []
                self.packet_table.setRowCount(0)
                
                for packet_info in self.packets:
                    if self.packet_matches_filter(packet_info, filter_expr):
                        self.filtered_packets.append(packet_info)
                        self.add_packet_to_table(packet_info, len(self.filtered_packets) - 1)
                
                self.status_bar.showMessage(f"Filter applied: {len(self.filtered_packets)} packets")
                
            except Exception as e:
                QMessageBox.warning(self, "Invalid Filter", f"Invalid filter:\n{str(e)}")
                self.filter_input.clear()
                self.current_filter = ""
        else:
            # Clear filter
            self.clear_capture_filter()
    
    def clear_capture_filter(self):
        """Clear capture filter"""
        self.filter_input.clear()
        self.current_filter = ""
        
        # Show all packets
        self.filtered_packets = list(self.packets)
        self.packet_table.setRowCount(0)
        
        for i, packet_info in enumerate(self.packets):
            self.add_packet_to_table(packet_info, i)
        
        self.status_bar.showMessage("Filter cleared")
    
    def packet_matches_filter(self, packet_info, filter_expr):
        """Check if packet matches filter"""
        if not filter_expr:
            return True
        
        # Convert to lowercase for case-insensitive matching
        filter_lower = filter_expr.lower()
        info_lower = packet_info.info.lower()
        
        # Basic protocol filtering
        protocol_checks = {
            "tcp": "TCP" in packet_info.protocols,
            "udp": "UDP" in packet_info.protocols,
            "http": "HTTP" in packet_info.protocols,
            "https": "HTTPS" in packet_info.protocols,
            "dns": "DNS" in packet_info.protocols,
            "dhcp": "DHCP" in packet_info.protocols,
            "arp": "ARP" in packet_info.protocols,
            "icmp": "ICMP" in packet_info.protocols,
            "ssh": "SSH" in packet_info.protocols,
            "ftp": "FTP" in packet_info.protocols,
            "suspicious": packet_info.is_suspicious,
        }
        
        for proto, check in protocol_checks.items():
            if proto in filter_lower and not check:
                return False
        
        # IP address filtering
        if "host" in filter_lower or "src" in filter_lower or "dst" in filter_lower:
            parts = filter_expr.split()
            for i, part in enumerate(parts):
                part_lower = part.lower()
                if part_lower in ["host", "src", "dst", "src host", "dst host"]:
                    if i + 1 < len(parts):
                        ip = parts[i + 1]
                        if part_lower in ["host", "src host"] and ip != packet_info.src_ip:
                            return False
                        if part_lower in ["host", "dst host"] and ip != packet_info.dst_ip:
                            return False
        
        # Port filtering
        if "port" in filter_lower:
            parts = filter_expr.split()
            for i, part in enumerate(parts):
                if part.lower() == "port" and i + 1 < len(parts):
                    try:
                        port = int(parts[i + 1])
                        if str(port) not in [packet_info.src_port, packet_info.dst_port]:
                            return False
                    except:
                        pass
        
        # String matching
        if filter_lower in info_lower:
            return True
        
        return False
    
    def update_packet_count(self, count):
        """Update packet count display"""
        self.packet_counter = count
        elapsed = time.time() - self.capture_start_time if self.capture_start_time else 0
        if elapsed > 0:
            rate = count / elapsed
            self.stats_label.setText(f"Packets: {count} ({rate:.1f}/sec)")
        else:
            self.stats_label.setText(f"Packets: {count}")
        
        # Update quick stats
        self.update_quick_stats()
    
    def update_status(self, status_type, message):
        """Update status bar"""
        self.status_bar.showMessage(message)
        
        colors = {
            "info": "#3498db",
            "error": "#e74c3c",
            "warning": "#f39c12",
            "success": "#27ae60"
        }
        
        color = colors.get(status_type, "#3498db")
        self.status_bar.setStyleSheet(f"QStatusBar {{ color: {color}; font-weight: bold; background-color: #ecf0f1; }}")
    
    def save_capture(self):
        """Save capture to file"""
        if not self.packets:
            QMessageBox.warning(self, "No Data", "No packets to save!")
            return
        
        filename, _ = QFileDialog.getSaveFileName(
            self, "Save Capture", "", "PCAP Files (*.pcap);;PCAPNG Files (*.pcapng);;All Files (*)"
        )
        
        if filename:
            try:
                raw_packets = [p.packet for p in self.packets]
                scapy.wrpcap(filename, raw_packets)
                QMessageBox.information(self, "Success", f"Saved {len(raw_packets)} packets to {filename}")
            except Exception as e:
                self.show_error(f"Error saving: {str(e)}")
    
    def load_capture(self):
        """Load capture from file"""
        filename, _ = QFileDialog.getOpenFileName(
            self, "Open Capture", "", "Capture Files (*.pcap *.pcapng *.cap);;All Files (*)"
        )
        
        if filename:
            try:
                # Stop current capture
                if self.capture_running:
                    self.stop_capture()
                
                # Load packets
                packets = scapy.rdpcap(filename)
                
                # Clear current
                self.packets.clear()
                self.filtered_packets = []
                self.packet_table.setRowCount(0)
                
                # Add packets
                for i, packet in enumerate(packets):
                    packet_info = PacketInfo(packet)
                    self.packets.append(packet_info)
                    self.filtered_packets.append(packet_info)
                    self.add_packet_to_table(packet_info, i)
                
                self.status_bar.showMessage(f"Loaded {len(packets)} packets from {filename}")
                
            except Exception as e:
                self.show_error(f"Error loading: {str(e)}")
    
    def export_packets(self):
        """Export packets to various formats"""
        if not self.packets:
            QMessageBox.warning(self, "No Data", "No packets to export!")
            return
        
        formats = ["CSV", "JSON", "TXT", "PDML"]
        format, ok = QInputDialog.getItem(
            self, "Export Format", "Select format:", formats, 0, False
        )
        
        if ok and format:
            filename, _ = QFileDialog.getSaveFileName(
                self, f"Export as {format}", "", f"{format} Files (*.{format.lower()})"
            )
            
            if filename:
                try:
                    if format == "CSV":
                        self.export_csv(filename)
                    elif format == "JSON":
                        self.export_json(filename)
                    elif format == "TXT":
                        self.export_txt(filename)
                    elif format == "PDML":
                        self.export_pdml(filename)
                    
                    QMessageBox.information(self, "Success", f"Exported to {filename}")
                except Exception as e:
                    self.show_error(f"Error exporting: {str(e)}")
    
    def export_csv(self, filename):
        """Export to CSV"""
        with open(filename, 'w', encoding='utf-8') as f:
            f.write("Suspicious,No,Time,Source,Destination,Protocol,Length,Info\n")
            for i, packet in enumerate(self.packets):
                src = f"{packet.src_ip}:{packet.src_port}" if packet.src_port else packet.src_ip
                dst = f"{packet.dst_ip}:{packet.dst_port}" if packet.dst_port else packet.dst_ip
                f.write(f'{packet.is_suspicious},{i+1},{packet.timestamp},{src},{dst},{",".join(packet.protocols)},{packet.length},"{packet.info}"\n')
    
    def export_json(self, filename):
        """Export to JSON"""
        data = []
        for packet in self.packets:
            data.append({
                "timestamp": packet.timestamp.isoformat(),
                "source": packet.src_ip,
                "destination": packet.dst_ip,
                "protocols": packet.protocols,
                "length": packet.length,
                "info": packet.info,
                "suspicious": packet.is_suspicious,
                "suspicious_reasons": packet.suspicious_reason
            })
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
    
    def export_txt(self, filename):
        """Export to text"""
        with open(filename, 'w', encoding='utf-8') as f:
            for i, packet in enumerate(self.packets):
                f.write(f"Packet {i+1}:\n")
                if packet.is_suspicious:
                    f.write(f"  ⚠️ SUSPICIOUS: {', '.join(packet.suspicious_reason)}\n")
                f.write(f"  Time: {packet.timestamp}\n")
                f.write(f"  Source: {packet.src_ip}:{packet.src_port}\n")
                f.write(f"  Destination: {packet.dst_ip}:{packet.dst_port}\n")
                f.write(f"  Protocols: {', '.join(packet.protocols)}\n")
                f.write(f"  Length: {packet.length}\n")
                f.write(f"  Info: {packet.info}\n\n")
    
    def export_pdml(self, filename):
        """Export to PDML (Packet Details Markup Language)"""
        with open(filename, 'w', encoding='utf-8') as f:
            f.write('<?xml version="1.0" encoding="UTF-8"?>\n')
            f.write('<pdml version="0" creator="PacketSniffer">\n')
            
            for i, packet in enumerate(self.packets):
                f.write(f'  <packet>\n')
                f.write(f'    <proto name="frame" showname="Frame {i+1}" size="{packet.length}">\n')
                f.write(f'      <field name="frame.time" showname="Arrival Time" value="{packet.timestamp.isoformat()}"/>\n')
                if packet.is_suspicious:
                    f.write(f'      <field name="frame.suspicious" showname="Suspicious" value="true"/>\n')
                f.write(f'    </proto>\n')
                f.write(f'  </packet>\n')
            
            f.write('</pdml>\n')
    
    def export_alerts(self):
        """Export security alerts"""
        if not self.security_alerts:
            QMessageBox.warning(self, "No Data", "No alerts to export!")
            return
        
        filename, _ = QFileDialog.getSaveFileName(
            self, "Export Alerts", "", "JSON Files (*.json);;CSV Files (*.csv);;All Files (*)"
        )
        
        if filename:
            try:
                if filename.endswith('.csv'):
                    with open(filename, 'w', encoding='utf-8') as f:
                        f.write("Timestamp,Type,Severity,Source,Destination,Description\n")
                        for alert in self.security_alerts:
                            f.write(f"{alert.timestamp},{alert.alert_type},{alert.severity},{alert.source},{alert.destination},{alert.description}\n")
                else:
                    data = []
                    for alert in self.security_alerts:
                        data.append({
                            "timestamp": alert.timestamp.isoformat(),
                            "type": alert.alert_type,
                            "severity": alert.severity,
                            "source": alert.source,
                            "destination": alert.destination,
                            "description": alert.description,
                            "acknowledged": alert.acknowledged
                        })
                    
                    with open(filename, 'w', encoding='utf-8') as f:
                        json.dump(data, f, indent=2)
                
                QMessageBox.information(self, "Success", f"Alerts exported to {filename}")
            except Exception as e:
                self.show_error(f"Error exporting: {str(e)}")
    
    def copy_selected(self):
        """Copy selected packet info"""
        selected = self.packet_table.selectedItems()
        if not selected:
            return
        
        text = ""
        row = selected[0].row()
        for col in range(self.packet_table.columnCount()):
            item = self.packet_table.item(row, col)
            if item:
                text += item.text() + "\t"
        
        clipboard = QApplication.clipboard()
        clipboard.setText(text.strip())
    
    def find_packet(self):
        """Find packet dialog"""
        text, ok = QInputDialog.getText(self, "Find Packet", "Search for:")
        if ok and text:
            # Search in packet list
            for row in range(self.packet_table.rowCount()):
                for col in range(self.packet_table.columnCount()):
                    item = self.packet_table.item(row, col)
                    if item and text.lower() in item.text().lower():
                        self.packet_table.selectRow(row)
                        self.packet_table.scrollToItem(item)
                        return
            
            QMessageBox.information(self, "Not Found", "Text not found in packets.")
    
    def zoom_in(self):
        """Zoom in text"""
        font = self.detail_tree.font()
        font.setPointSize(font.pointSize() + 1)
        self.detail_tree.setFont(font)
        self.hex_text.setFont(font)
        self.raw_text.setFont(font)
        self.security_text.setFont(font)
    
    def zoom_out(self):
        """Zoom out text"""
        font = self.detail_tree.font()
        if font.pointSize() > 6:
            font.setPointSize(font.pointSize() - 1)
            self.detail_tree.setFont(font)
            self.hex_text.setFont(font)
            self.raw_text.setFont(font)
            self.security_text.setFont(font)
    
    def toggle_auto_scroll(self):
        """Toggle auto-scroll"""
        self.auto_scroll = self.auto_scroll_action.isChecked()
    
    def capture_options(self):
        """Capture options dialog"""
        dialog = QDialog(self)
        dialog.setWindowTitle("Capture Options")
        dialog.setGeometry(300, 300, 400, 300)
        
        layout = QVBoxLayout(dialog)
        
        # Buffer size
        buffer_label = QLabel("Capture Buffer Size (packets):")
        layout.addWidget(buffer_label)
        
        buffer_spin = QSpinBox()
        buffer_spin.setRange(1000, 1000000)
        buffer_spin.setValue(100000)
        buffer_spin.setSingleStep(10000)
        layout.addWidget(buffer_spin)
        
        # Update interval
        update_label = QLabel("Update Interval (ms):")
        layout.addWidget(update_label)
        
        update_spin = QSpinBox()
        update_spin.setRange(10, 1000)
        update_spin.setValue(100)
        update_spin.setSingleStep(10)
        layout.addWidget(update_spin)
        
        # Promiscuous mode
        promisc_check = QCheckBox("Promiscuous Mode")
        promisc_check.setChecked(True)
        layout.addWidget(promisc_check)
        
        # Buttons
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        
        if dialog.exec_() == QDialog.Accepted:
            # Apply settings
            self.packets = deque(maxlen=buffer_spin.value())
            self.update_interval = update_spin.value() / 1000.0
            QMessageBox.information(self, "Settings", "Settings will take effect on next capture.")
    
    def configure_alerts(self):
        """Configure alert thresholds"""
        dialog = QDialog(self)
        dialog.setWindowTitle("Alert Configuration")
        dialog.setGeometry(300, 300, 400, 400)
        
        layout = QVBoxLayout(dialog)
        
        layout.addWidget(QLabel("Alert Thresholds:"))
        
        # Create input fields for thresholds
        thresholds = {
            "ARP Spoofing": "arp_spoof",
            "Ping Flood (per sec)": "ping_flood",
            "SYN Flood (per sec)": "syn_flood",
            "Port Scan (ports/10s)": "port_scan",
            "ICMP Redirect": "icmp_redirect",
            "SMB Attacks": "smb_attack"
        }
        
        inputs = {}
        for label, key in thresholds.items():
            hbox = QHBoxLayout()
            hbox.addWidget(QLabel(label))
            spin = QSpinBox()
            spin.setRange(1, 1000)
            spin.setValue(self.capture_thread.alert_thresholds.get(key, 5) if self.capture_thread else 5)
            hbox.addWidget(spin)
            layout.addLayout(hbox)
            inputs[key] = spin
        
        # Buttons
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        
        if dialog.exec_() == QDialog.Accepted and self.capture_thread:
            for key, spin in inputs.items():
                self.capture_thread.alert_thresholds[key] = spin.value()
            QMessageBox.information(self, "Success", "Alert thresholds updated.")
    
    def show_all_alerts(self):
        """Show all alerts in a dialog"""
        if not self.security_alerts:
            QMessageBox.information(self, "No Alerts", "No security alerts have been generated.")
            return
        
        dialog = QDialog(self)
        dialog.setWindowTitle(f"Security Alerts ({len(self.security_alerts)})")
        dialog.setGeometry(400, 400, 800, 500)
        
        layout = QVBoxLayout(dialog)
        
        table = QTableWidget()
        table.setColumnCount(6)
        table.setHorizontalHeaderLabels(["Time", "Type", "Severity", "Source", "Destination", "Description"])
        table.setRowCount(len(self.security_alerts))
        
        for i, alert in enumerate(self.security_alerts):
            time_str = alert.timestamp.strftime("%H:%M:%S")
            table.setItem(i, 0, QTableWidgetItem(time_str))
            table.setItem(i, 1, QTableWidgetItem(alert.alert_type))
            
            severity_item = QTableWidgetItem(alert.severity)
            severity_colors = {
                "Low": QColor(241, 196, 15),
                "Medium": QColor(230, 126, 34),
                "High": QColor(231, 76, 60),
                "Critical": QColor(192, 57, 43)
            }
            severity_item.setForeground(severity_colors.get(alert.severity, QColor(255, 255, 255)))
            table.setItem(i, 2, severity_item)
            
            table.setItem(i, 3, QTableWidgetItem(alert.source))
            table.setItem(i, 4, QTableWidgetItem(alert.destination))
            table.setItem(i, 5, QTableWidgetItem(alert.description))
        
        table.resizeColumnsToContents()
        table.setSortingEnabled(True)
        layout.addWidget(table)
        
        # Export button
        export_btn = QPushButton("Export Alerts")
        export_btn.clicked.connect(lambda: self.export_alerts())
        layout.addWidget(export_btn)
        
        # Close button
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(dialog.accept)
        layout.addWidget(close_btn)
        
        dialog.exec_()
    
    def clear_acknowledged_alerts(self):
        """Clear acknowledged alerts"""
        self.security_alerts = [a for a in self.security_alerts if not a.acknowledged]
        self.alert_widget.alerts = self.security_alerts
        self.alert_widget.alert_list.clear()
        for alert in self.security_alerts:
            self.alert_widget.add_alert(alert)
        self.alert_widget.update_counter()
    
    def show_protocol_stats(self):
        """Show protocol statistics"""
        if not self.packets:
            QMessageBox.information(self, "No Data", "No packets captured yet.")
            return
        
        stats = defaultdict(int)
        suspicious_stats = defaultdict(int)
        for packet in self.packets:
            for proto in packet.protocols:
                stats[proto] += 1
            if packet.is_suspicious:
                for reason in packet.suspicious_reason:
                    suspicious_stats[reason] += 1
        
        dialog = QDialog(self)
        dialog.setWindowTitle("Protocol Statistics")
        dialog.setGeometry(400, 400, 600, 500)
        
        layout = QVBoxLayout(dialog)
        
        # Protocol stats
        layout.addWidget(QLabel("<b>Protocol Distribution:</b>"))
        proto_table = QTableWidget()
        proto_table.setColumnCount(2)
        proto_table.setHorizontalHeaderLabels(["Protocol", "Count"])
        proto_table.setRowCount(len(stats))
        
        for i, (proto, count) in enumerate(sorted(stats.items(), key=lambda x: x[1], reverse=True)):
            proto_table.setItem(i, 0, QTableWidgetItem(proto))
            proto_table.setItem(i, 1, QTableWidgetItem(str(count)))
        
        proto_table.resizeColumnsToContents()
        layout.addWidget(proto_table)
        
        # Suspicious activity stats
        if suspicious_stats:
            layout.addWidget(QLabel("<b>Suspicious Activity:</b>"))
            susp_table = QTableWidget()
            susp_table.setColumnCount(2)
            susp_table.setHorizontalHeaderLabels(["Reason", "Count"])
            susp_table.setRowCount(len(suspicious_stats))
            
            for i, (reason, count) in enumerate(sorted(suspicious_stats.items(), key=lambda x: x[1], reverse=True)):
                susp_table.setItem(i, 0, QTableWidgetItem(reason))
                susp_table.setItem(i, 1, QTableWidgetItem(str(count)))
            
            susp_table.resizeColumnsToContents()
            layout.addWidget(susp_table)
        
        buttons = QDialogButtonBox(QDialogButtonBox.Ok)
        buttons.accepted.connect(dialog.accept)
        layout.addWidget(buttons)
        
        dialog.exec_()
    
    def show_endpoint_stats(self):
        """Show endpoint statistics"""
        if not self.packets:
            QMessageBox.information(self, "No Data", "No packets captured yet.")
            return
        
        endpoints = defaultdict(lambda: {"sent": 0, "received": 0, "bytes": 0, "suspicious": 0})
        
        for packet in self.packets:
            if packet.src_ip:
                endpoints[packet.src_ip]["sent"] += 1
                endpoints[packet.src_ip]["bytes"] += packet.length
                if packet.is_suspicious:
                    endpoints[packet.src_ip]["suspicious"] += 1
            if packet.dst_ip:
                endpoints[packet.dst_ip]["received"] += 1
        
        dialog = QDialog(self)
        dialog.setWindowTitle("Endpoint Statistics")
        dialog.setGeometry(400, 400, 800, 500)
        
        layout = QVBoxLayout(dialog)
        
        table = QTableWidget()
        table.setColumnCount(5)
        table.setHorizontalHeaderLabels(["IP Address", "Packets Sent", "Packets Received", "Bytes Total", "Suspicious"])
        table.setRowCount(len(endpoints))
        
        for i, (ip, data) in enumerate(sorted(endpoints.items(), key=lambda x: x[1]["bytes"], reverse=True)):
            table.setItem(i, 0, QTableWidgetItem(ip))
            table.setItem(i, 1, QTableWidgetItem(str(data["sent"])))
            table.setItem(i, 2, QTableWidgetItem(str(data["received"])))
            table.setItem(i, 3, QTableWidgetItem(str(data["bytes"])))
            
            susp_item = QTableWidgetItem(str(data["suspicious"]))
            if data["suspicious"] > 0:
                susp_item.setForeground(QColor(231, 76, 60))
                susp_item.setFont(QFont("", -1, QFont.Bold))
            table.setItem(i, 4, susp_item)
        
        table.resizeColumnsToContents()
        layout.addWidget(table)
        
        buttons = QDialogButtonBox(QDialogButtonBox.Ok)
        buttons.accepted.connect(dialog.accept)
        layout.addWidget(buttons)
        
        dialog.exec_()
    
    def show_security_stats(self):
        """Show security statistics"""
        if not self.security_alerts:
            QMessageBox.information(self, "No Data", "No security alerts have been generated.")
            return
        
        dialog = QDialog(self)
        dialog.setWindowTitle("Security Statistics")
        dialog.setGeometry(400, 400, 600, 400)
        
        layout = QVBoxLayout(dialog)
        
        # Alert counts by type
        alert_types = defaultdict(int)
        alert_severities = defaultdict(int)
        top_sources = defaultdict(int)
        
        for alert in self.security_alerts:
            alert_types[alert.alert_type] += 1
            alert_severities[alert.severity] += 1
            top_sources[alert.source] += 1
        
        # Summary
        summary = QTextEdit()
        summary.setReadOnly(True)
        summary.setMaximumHeight(150)
        summary_text = f"Total Alerts: {len(self.security_alerts)}\n\n"
        summary_text += "Severity Breakdown:\n"
        for severity, count in sorted(alert_severities.items(), key=lambda x: x[1], reverse=True):
            summary_text += f"  {severity}: {count}\n"
        summary.setText(summary_text)
        layout.addWidget(summary)
        
        # Alert types table
        layout.addWidget(QLabel("<b>Alert Types:</b>"))
        type_table = QTableWidget()
        type_table.setColumnCount(2)
        type_table.setHorizontalHeaderLabels(["Alert Type", "Count"])
        type_table.setRowCount(len(alert_types))
        
        for i, (atype, count) in enumerate(sorted(alert_types.items(), key=lambda x: x[1], reverse=True)):
            type_table.setItem(i, 0, QTableWidgetItem(atype))
            type_table.setItem(i, 1, QTableWidgetItem(str(count)))
        
        type_table.resizeColumnsToContents()
        layout.addWidget(type_table)
        
        # Top sources
        layout.addWidget(QLabel("<b>Top Alert Sources:</b>"))
        source_table = QTableWidget()
        source_table.setColumnCount(2)
        source_table.setHorizontalHeaderLabels(["Source", "Alerts"])
        source_table.setRowCount(min(10, len(top_sources)))
        
        for i, (source, count) in enumerate(sorted(top_sources.items(), key=lambda x: x[1], reverse=True)[:10]):
            source_table.setItem(i, 0, QTableWidgetItem(source))
            source_table.setItem(i, 1, QTableWidgetItem(str(count)))
        
        source_table.resizeColumnsToContents()
        layout.addWidget(source_table)
        
        buttons = QDialogButtonBox(QDialogButtonBox.Ok)
        buttons.accepted.connect(dialog.accept)
        layout.addWidget(buttons)
        
        dialog.exec_()
    
    def follow_tcp_stream(self):
        """Follow TCP stream"""
        selected = self.packet_table.selectedItems()
        if not selected:
            QMessageBox.information(self, "No Selection", "Select a TCP packet first.")
            return
        
        row = selected[0].row()
        packet_list = self.filtered_packets if self.current_filter else list(self.packets)
        
        if row >= len(packet_list):
            return
        
        packet = packet_list[row]
        if "TCP" not in packet.protocols:
            QMessageBox.information(self, "Not TCP", "Selected packet is not TCP.")
            return
        
        # Find related packets in the same stream
        stream_packets = []
        for p in self.packets:
            if ("TCP" in p.protocols and 
                ((p.src_ip == packet.src_ip and p.src_port == packet.src_port and
                  p.dst_ip == packet.dst_ip and p.dst_port == packet.dst_port) or
                 (p.src_ip == packet.dst_ip and p.src_port == packet.dst_port and
                  p.dst_ip == packet.src_ip and p.dst_port == packet.src_port))):
                stream_packets.append(p)
        
        if not stream_packets:
            QMessageBox.information(self, "No Stream", "No related packets found.")
            return
        
        # Show stream dialog
        dialog = QDialog(self)
        dialog.setWindowTitle(f"TCP Stream: {packet.src_ip}:{packet.src_port} ↔ {packet.dst_ip}:{packet.dst_port}")
        dialog.setGeometry(400, 400, 800, 600)
        
        layout = QVBoxLayout(dialog)
        
        text_edit = QTextEdit()
        text_edit.setFont(QFont("Courier New", 10))
        text_edit.setReadOnly(True)
        
        # Build stream text with direction indicators
        stream_text = ""
        for p in sorted(stream_packets, key=lambda x: x.timestamp):
            direction = "→" if (p.src_ip == packet.src_ip and p.src_port == packet.src_port) else "←"
            suspicious_marker = "⚠️ " if p.is_suspicious else ""
            stream_text += f"{p.timestamp.strftime('%H:%M:%S.%f')[:-3]} {suspicious_marker}{direction} "
            
            if Raw in p.packet:
                try:
                    payload = bytes(p.packet[Raw].load)
                    # Try to decode as text
                    try:
                        text = payload.decode('utf-8', errors='ignore')
                        # Clean up text for display
                        text = ''.join(char if ord(char) >= 32 and ord(char) < 127 else '.' for char in text)
                        stream_text += f"{text}\n"
                    except:
                        stream_text += f"[{len(payload)} bytes binary data]\n"
                except:
                    stream_text += "[No payload]\n"
            else:
                stream_text += "[No payload]\n"
        
        text_edit.setText(stream_text)
        layout.addWidget(text_edit)
        
        # Export button
        export_btn = QPushButton("Export Stream")
        export_btn.clicked.connect(lambda: self.export_stream(stream_text))
        layout.addWidget(export_btn)
        
        buttons = QDialogButtonBox(QDialogButtonBox.Ok)
        buttons.accepted.connect(dialog.accept)
        layout.addWidget(buttons)
        
        dialog.exec_()
    
    def export_stream(self, stream_text):
        """Export TCP stream to file"""
        filename, _ = QFileDialog.getSaveFileName(
            self, "Export Stream", "", "Text Files (*.txt);;All Files (*)"
        )
        
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write(stream_text)
                QMessageBox.information(self, "Success", f"Stream exported to {filename}")
            except Exception as e:
                self.show_error(f"Error exporting: {str(e)}")
    
    def decode_as(self):
        """Decode as dialog"""
        QMessageBox.information(self, "Decode As", 
            "This feature allows you to specify how to decode certain protocols.\n\n"
            "Future version will include protocol decoding options.")
    
    def show_error(self, message):
        """Show error message"""
        QMessageBox.critical(self, "Error", message)
    
    def show_error_message(self, title, message):
        """Show error message dialog"""
        msg = QMessageBox()
        msg.setIcon(QMessageBox.Critical)
        msg.setWindowTitle(title)
        msg.setText(message)
        msg.exec_()
    
    def show_about(self):
        """Show about dialog"""
        about_text = f"""
        <h2>PacketSniffer Pro - Real-time Network Analyzer</h2>
        <p>Version 3.0 - Multi-Platform Edition with Security Alerts</p>
        
        <p>A Wireshark-like packet analyzer with real-time capture capabilities and security monitoring.</p>
        
        <h3>Features:</h3>
        <ul>
        <li>Real-time packet capture and display</li>
        <li>Protocol decoding and analysis</li>
        <li><b>Security Alert System:</b></li>
        <ul>
        <li>ARP spoofing detection</li>
        <li>Ping flood detection</li>
        <li>SYN flood detection</li>
        <li>Port scan detection</li>
        <li>Ping sweep detection</li>
        <li>Suspicious protocol alerts</li>
        </ul>
        <li>Filter expressions like Wireshark</li>
        <li>Packet details and hex view</li>
        <li>Statistics and endpoint analysis</li>
        <li>TCP stream following</li>
        <li>Export to multiple formats</li>
        </ul>
        
        <p><b>Note:</b> Requires administrator/root privileges for full functionality.</p>
        
        <p>Created for network analysis and security monitoring.</p>
        """
        
        QMessageBox.about(self, "About PacketSniffer Pro", about_text)
    
    def apply_wireshark_theme(self):
        """Apply Wireshark-like theme"""
        style = """
        QMainWindow {
            background-color: #ecf0f1;
        }
        
        QTableWidget {
            background-color: white;
            alternate-background-color: #f8f9f9;
            gridline-color: #bdc3c7;
            border: 1px solid #bdc3c7;
            font-family: "Courier New", monospace;
            font-size: 11px;
        }
        
        QTableWidget::item {
            padding: 4px;
            border-right: 1px solid #ecf0f1;
            border-bottom: 1px solid #ecf0f1;
        }
        
        QTableWidget::item:selected {
            background-color: #3498db;
            color: white;
        }
        
        QHeaderView::section {
            background-color: #34495e;
            color: white;
            padding: 6px;
            border: 1px solid #2c3e50;
            font-weight: bold;
        }
        
        QTreeWidget {
            background-color: white;
            alternate-background-color: #f8f9f9;
            border: 1px solid #bdc3c7;
            font-family: "Courier New", monospace;
            font-size: 11px;
        }
        
        QTextEdit {
            background-color: white;
            border: 1px solid #bdc3c7;
            font-family: "Courier New", monospace;
            font-size: 11px;
        }
        
        QTabWidget::pane {
            border: 1px solid #bdc3c7;
            background-color: white;
        }
        
        QTabBar::tab {
            background-color: #ecf0f1;
            padding: 6px 12px;
            margin-right: 2px;
            border: 1px solid #bdc3c7;
            border-bottom: none;
            border-top-left-radius: 4px;
            border-top-right-radius: 4px;
        }
        
        QTabBar::tab:selected {
            background-color: white;
            font-weight: bold;
            border-bottom: 1px solid white;
        }
        
        QTabBar::tab:hover:!selected {
            background-color: #d5dbdb;
        }
        
        QLineEdit {
            padding: 5px;
            border: 1px solid #bdc3c7;
            border-radius: 3px;
            background-color: white;
        }
        
        QLineEdit:focus {
            border: 1px solid #3498db;
        }
        
        QComboBox {
            padding: 5px;
            border: 1px solid #bdc3c7;
            border-radius: 3px;
            background-color: white;
        }
        
        QComboBox::drop-down {
            border: none;
        }
        
        QPushButton {
            padding: 6px 12px;
            border: none;
            border-radius: 3px;
            background-color: #3498db;
            color: white;
            font-weight: bold;
        }
        
        QPushButton:hover {
            background-color: #5dade2;
        }
        
        QPushButton:pressed {
            background-color: #2c81ba;
        }
        
        QStatusBar {
            background-color: #ecf0f1;
            color: #2c3e50;
            border-top: 1px solid #bdc3c7;
        }
        
        QMenuBar {
            background-color: #2c3e50;
            color: white;
            border-bottom: 1px solid #1a2632;
        }
        
        QMenuBar::item {
            background-color: transparent;
            padding: 4px 10px;
        }
        
        QMenuBar::item:selected {
            background-color: #34495e;
        }
        
        QToolBar {
            background-color: #34495e;
            border: none;
            padding: 4px;
            spacing: 4px;
        }
        
        QToolButton {
            background-color: transparent;
            border: none;
            border-radius: 3px;
            padding: 4px;
        }
        
        QToolButton:hover {
            background-color: #3d566e;
        }
        
        QToolButton:pressed {
            background-color: #2c3e50;
        }
        
        QScrollBar:vertical {
            border: none;
            background-color: #ecf0f1;
            width: 12px;
            border-radius: 6px;
        }
        
        QScrollBar::handle:vertical {
            background-color: #bdc3c7;
            min-height: 20px;
            border-radius: 6px;
        }
        
        QScrollBar::handle:vertical:hover {
            background-color: #95a5a6;
        }
        
        QScrollBar:horizontal {
            border: none;
            background-color: #ecf0f1;
            height: 12px;
            border-radius: 6px;
        }
        
        QScrollBar::handle:horizontal {
            background-color: #bdc3c7;
            min-width: 20px;
            border-radius: 6px;
        }
        
        QScrollBar::handle:horizontal:hover {
            background-color: #95a5a6;
        }
        """
        
        self.setStyleSheet(style)
    
    def closeEvent(self, event):
        """Handle window close"""
        if self.capture_running:
            reply = QMessageBox.question(
                self, "Stop Capture",
                "Capture is still running. Stop and exit?",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.Yes
            )
            
            if reply == QMessageBox.Yes:
                self.stop_capture()
                event.accept()
            else:
                event.ignore()
        else:
            event.accept()

def main():
    """Main application entry point"""
    # Install dependencies if requested
    if len(sys.argv) > 1 and sys.argv[1] == "--install":
        install_dependencies()
        sys.exit(0)
    
    # Check dependencies
    if not SCAPY_AVAILABLE or not PYQT_AVAILABLE:
        print("Missing dependencies. Run with --install flag:")
        print(f"{sys.executable} {sys.argv[0]} --install")
        sys.exit(1)
    
    # Setup application
    app = QApplication(sys.argv)
    app.setApplicationName("PacketSniffer Pro")
    app.setStyle("Fusion")
    
    # Set application-wide font
    font = QFont("Segoe UI", 9)
    app.setFont(font)
    
    # Create and show window
    window = PacketSnifferGUI()
    window.show()
    
    sys.exit(app.exec_())

if __name__ == "__main__":
    main()