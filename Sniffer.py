import threading
import queue
import time
import sys
import csv
import re
import os
from datetime import datetime, timedelta
from collections import Counter, defaultdict
from scapy.all import sniff, TCP, IP, UDP, Raw, ICMP, DNS, DNSQR, DNSRR, wrpcap, rdpcap
import dearpygui.dearpygui as dpg
import matplotlib
matplotlib.use('Agg')  # Use non-interactive backend
import matplotlib.pyplot as plt
from io import BytesIO
import base64

MAX_LINES = 500
POLL_INTERVAL = 0.05

# Runtime control and state
sniff_thread = None
stop_event = threading.Event()
pause_event = threading.Event()

timer_state = {
    'running': False,
    'start_time': None,   # datetime when started/resumed
    'elapsed': 0.0        # accumulated seconds while not running
}

# Storage caps and IDs
RAW_PACKETS_LIMIT = 2000
next_packet_id = 1
imported_mode = False  # when True, UI reflects imported PCAP analysis

packet_queue = queue.Queue()
packets = []  # full packet info
malicious_packets = []  # subset flagged by predictor
current_view = { 'all': [], 'mal': [] }  # items currently shown in listboxes
raw_packets = []  # store raw scapy packets for PCAP export
session_history = []  # list of {timestamp, packets, malicious_packets, stats_snapshot}

# Enhanced statistics tracking
stats = {
    'total': 0,
    'tcp': 0,
    'udp': 0,
    'icmp': 0,
    'dns': 0,
    'http': 0,
    'https': 0,
    'src_ips': Counter(),
    'dst_ips': Counter(),
    'src_ports': Counter(),
    'dst_ports': Counter(),
    'flags': Counter(),
    'retransmissions': 0,
    'bandwidth': 0
}

# Security analysis tracking
security_stats = {
    'unencrypted_http': 0,
    'unencrypted_ftp': 0,
    'unencrypted_telnet': 0,
    'suspicious_ports': 0,
    'port_scans_detected': 0,
    'syn_floods_detected': 0,
    'malformed_packets': 0,
    'dns_queries': 0,
    'potential_threats': [],
    'vulnerabilities': []
}

# Network troubleshooting tracking
network_health = {
    'packet_loss_indicators': 0,
    'retransmissions': 0,
    'out_of_order': 0,
    'duplicate_acks': 0,
    'zero_window': 0,
    'connection_resets': 0,
    'latency_issues': []
}

# Threat detection tracking
threat_tracker = {
    'syn_packets': defaultdict(lambda: {'count': 0, 'last_seen': None, 'ports': set()}),
    'connection_attempts': defaultdict(lambda: {'count': 0, 'last_seen': None}),
    'bandwidth_per_ip': defaultdict(int),
    'tcp_sequences': defaultdict(set)
}

filter_settings = {
    'src_ip': '',
    'dst_ip': '',
    'port': '',
    'flags': ''
}

# Well-known ports and services
KNOWN_PORTS = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
    80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB',
    3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 6379: 'Redis',
    8080: 'HTTP-Alt', 27017: 'MongoDB'
}

SUSPICIOUS_PORTS = {31337, 12345, 54321, 1337, 6667, 6666}  # Common backdoor ports
UNENCRYPTED_PROTOCOLS = {21, 23, 80, 110, 143}  # FTP, Telnet, HTTP, POP3, IMAP

def analyze_security_threats(pkt_info, pkt):
    """Analyze packet for security threats and vulnerabilities"""
    threats = []
    vulnerabilities = []
    
    src_ip = pkt_info['src_ip']
    dst_port = pkt_info.get('dst_port', 0)
    src_port = pkt_info.get('src_port', 0)
    
    # Check for unencrypted protocols
    if dst_port in UNENCRYPTED_PROTOCOLS or src_port in UNENCRYPTED_PROTOCOLS:
        protocol_name = KNOWN_PORTS.get(dst_port, KNOWN_PORTS.get(src_port, 'Unknown'))
        if dst_port == 80 or src_port == 80:
            security_stats['unencrypted_http'] += 1
            vulnerabilities.append(f"Unencrypted HTTP traffic on port 80")
        elif dst_port == 21 or src_port == 21:
            security_stats['unencrypted_ftp'] += 1
            vulnerabilities.append(f"Unencrypted FTP traffic on port 21")
        elif dst_port == 23 or src_port == 23:
            security_stats['unencrypted_telnet'] += 1
            vulnerabilities.append(f"CRITICAL: Unencrypted Telnet on port 23")
    
    # Check for suspicious ports
    if dst_port in SUSPICIOUS_PORTS or src_port in SUSPICIOUS_PORTS:
        security_stats['suspicious_ports'] += 1
        threats.append(f"Suspicious port detected: {dst_port if dst_port in SUSPICIOUS_PORTS else src_port}")
    
    # Port scan detection (SYN packets to multiple ports from same IP)
    if pkt_info.get('protocol') == 'TCP' and 'S' in pkt_info.get('flags', ''):
        threat_tracker['syn_packets'][src_ip]['count'] += 1
        threat_tracker['syn_packets'][src_ip]['last_seen'] = datetime.now()
        threat_tracker['syn_packets'][src_ip]['ports'].add(dst_port)
        
        # If more than 10 different ports in 10 seconds = port scan
        if len(threat_tracker['syn_packets'][src_ip]['ports']) > 10:
            security_stats['port_scans_detected'] += 1
            threats.append(f"PORT SCAN detected from {src_ip}")
    
    # SYN flood detection (many SYN packets without ACK)
    if pkt_info.get('protocol') == 'TCP':
        flags = pkt_info.get('flags', '')
        if flags == 'S':  # SYN only
            threat_tracker['connection_attempts'][src_ip]['count'] += 1
            threat_tracker['connection_attempts'][src_ip]['last_seen'] = datetime.now()
            
            # If more than 50 SYN packets in short time = potential SYN flood
            if threat_tracker['connection_attempts'][src_ip]['count'] > 50:
                security_stats['syn_floods_detected'] += 1
                threats.append(f"Potential SYN FLOOD from {src_ip}")
    
    # Check for sensitive data in unencrypted traffic
    if pkt.haslayer(Raw) and dst_port in UNENCRYPTED_PROTOCOLS:
        payload_str = bytes(pkt[Raw].load).decode('utf-8', errors='ignore').lower()
        if any(keyword in payload_str for keyword in ['password', 'passwd', 'pwd', 'login', 'user']):
            threats.append(f"CRITICAL: Potential password in cleartext")
            vulnerabilities.append(f"Sensitive data transmitted unencrypted")
    
    # Network health checks
    if pkt_info.get('protocol') == 'TCP':
        flags = pkt_info.get('flags', '')
        seq = pkt[TCP].seq if pkt.haslayer(TCP) else 0
        
        # Retransmission detection
        conn_id = f"{src_ip}:{src_port}->{pkt_info['dst_ip']}:{dst_port}"
        if seq in threat_tracker['tcp_sequences'][conn_id]:
            network_health['retransmissions'] += 1
            vulnerabilities.append(f"TCP retransmission detected")
        else:
            threat_tracker['tcp_sequences'][conn_id].add(seq)
        
        # Connection reset
        if 'R' in flags:
            network_health['connection_resets'] += 1
            vulnerabilities.append(f"Connection reset detected")
    
    pkt_info['threats'] = threats
    pkt_info['vulnerabilities'] = vulnerabilities
    pkt_info['risk_level'] = 'CRITICAL' if threats else ('MEDIUM' if vulnerabilities else 'LOW')
    
    return pkt_info

def predict_malicious(pkt_info):
    """Heuristic prediction if a packet is malicious.
    Returns (label, score, reasons)
    """
    score = 0
    reasons = []

    # Suspicious/backdoor ports
    if pkt_info.get('dst_port') in SUSPICIOUS_PORTS or pkt_info.get('src_port') in SUSPICIOUS_PORTS:
        score += 2
        reasons.append("Suspicious/backdoor port in use")

    # Unencrypted protocols carrying sensitive keywords
    payload_ascii = (pkt_info.get('payload_ascii') or '').lower()
    if (pkt_info.get('dst_port') in UNENCRYPTED_PROTOCOLS or pkt_info.get('src_port') in UNENCRYPTED_PROTOCOLS):
        if any(k in payload_ascii for k in ['password', 'passwd', 'pwd', 'login=', 'user=']):
            score += 3
            reasons.append("Sensitive keywords over cleartext protocol")

    # TCP SYN without ACK (potential scan) with uncommon dest port
    if pkt_info.get('protocol') == 'TCP' and pkt_info.get('flags') == 'S':
        score += 1
        reasons.append("TCP SYN without ACK (scan-like)")
        dport = int(pkt_info.get('dst_port') or 0)
        if dport not in KNOWN_PORTS and dport not in UNENCRYPTED_PROTOCOLS and dport not in (0,):
            score += 1
            reasons.append("SYN to uncommon destination port")

    # Large payloads to uncommon high ports
    if int(pkt_info.get('length') or 0) > 1200 and int(pkt_info.get('dst_port') or 0) >= 1024:
        score += 1
        reasons.append("Large payload to high-numbered port")

    # Potential binary signatures in ASCII payload
    if any(sig in payload_ascii for sig in ['mzf', 'mz', 'pk\x03\x04', 'pe\x00\x00']):
        score += 1
        reasons.append("Binary signature found in payload")

    # DNS exfil patterns (simple): very long query
    dns_query = pkt_info.get('dns_query')
    if dns_query and len(dns_query) > 80:
        score += 1
        reasons.append("Very long DNS query (possible exfil)")

    # Combine with our earlier threat/risk assessment
    risk = pkt_info.get('risk_level', 'LOW')
    if risk == 'CRITICAL':
        score += 2
        reasons.append("Security analysis flagged CRITICAL")
    elif risk == 'MEDIUM':
        score += 1
        reasons.append("Security analysis flagged MEDIUM")

    label = 'Benign'
    if score >= 5:
        label = 'Malicious'
    elif score >= 2:
        label = 'Suspicious'

    return label, score, reasons

def extract_features(pkt_info):
    """Feature extractor for optional ML model. Returns a simple list of numeric features."""
    proto_tcp = 1 if pkt_info.get('protocol') == 'TCP' else 0
    proto_udp = 1 if pkt_info.get('protocol') == 'UDP' else 0
    proto_icmp = 1 if pkt_info.get('protocol') == 'ICMP' else 0
    dport = int(pkt_info.get('dst_port') or 0)
    sport = int(pkt_info.get('src_port') or 0)
    length = int(pkt_info.get('length') or 0)
    flags = str(pkt_info.get('flags') or '')
    flag_s = 1 if 'S' in flags else 0
    flag_a = 1 if 'A' in flags else 0
    flag_f = 1 if 'F' in flags else 0
    flag_r = 1 if 'R' in flags else 0
    unencrypted = 1 if (dport in UNENCRYPTED_PROTOCOLS or sport in UNENCRYPTED_PROTOCOLS) else 0
    susp_port = 1 if (dport in SUSPICIOUS_PORTS or sport in SUSPICIOUS_PORTS) else 0
    service_known = 1 if pkt_info.get('service') and pkt_info['service'] != 'Unknown' else 0
    dns_len = len(pkt_info.get('dns_query') or '')
    return [proto_tcp, proto_udp, proto_icmp, dport, sport, length, flag_s, flag_a, flag_f, flag_r, unencrypted, susp_port, service_known, dns_len]

ml_settings = {
    'enabled': False,
    'model': None,
    'model_path': os.path.join('models', 'sentinel_model.joblib')
}

def ml_predict_label(pkt_info):
    """If ML is enabled and loaded, return ('Malicious'|'Benign'|'Suspicious', score). Else return None."""
    if not ml_settings['enabled'] or ml_settings['model'] is None:
        return None
    try:
        X = [extract_features(pkt_info)]
        model = ml_settings['model']
        # Prefer predict_proba if available
        score = None
        label = None
        if hasattr(model, 'predict_proba'):
            proba = model.predict_proba(X)[0]
            # Attempt to find malicious class index
            if hasattr(model, 'classes_'):
                classes = list(model.classes_)
                if 'malicious' in classes:
                    idx = classes.index('malicious')
                    score = float(proba[idx])
            # Fall back: use max probability
            if score is None:
                score = float(max(proba))
        if hasattr(model, 'predict'):
            y = model.predict(X)[0]
            # Normalize common outputs
            y_str = str(y).lower()
            if 'mal' in y_str:
                label = 'Malicious'
            elif 'sus' in y_str:
                label = 'Suspicious'
            else:
                label = 'Benign'
        if label is None:
            label = 'Suspicious' if (score or 0) > 0.5 else 'Benign'
        return label, score or 0.0
    except Exception:
        return None

def handle_packet(pkt):
    packet_info = None
    
    if pkt.haslayer(IP):
        # Extract payload properly
        payload_data = ""
        payload_ascii = ""
        if pkt.haslayer(Raw):
            raw_data = bytes(pkt[Raw].load)
            payload_data = raw_data.hex()[:200]
            payload_ascii = raw_data.decode('utf-8', errors='ignore')[:100]
        
        timestamp = datetime.now()
        
        if pkt.haslayer(TCP):
            packet_info = {
                "protocol": "TCP",
                "src_ip": pkt[IP].src,
                "dst_ip": pkt[IP].dst,
                "src_port": pkt[TCP].sport,
                "dst_port": pkt[TCP].dport,
                "flags": str(pkt[TCP].flags),
                "length": len(pkt),
                "seq": pkt[TCP].seq,
                "ack": pkt[TCP].ack,
                "window": pkt[TCP].window,
                "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                "payload": payload_data if payload_data else "No payload",
                "payload_ascii": payload_ascii if payload_ascii else "",
                "service": KNOWN_PORTS.get(pkt[TCP].dport, 'Unknown')
            }
        elif pkt.haslayer(UDP):
            packet_info = {
                "protocol": "UDP",
                "src_ip": pkt[IP].src,
                "dst_ip": pkt[IP].dst,
                "src_port": pkt[UDP].sport,
                "dst_port": pkt[UDP].dport,
                "flags": "N/A",
                "length": len(pkt),
                "seq": 0,
                "ack": 0,
                "window": 0,
                "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                "payload": payload_data if payload_data else "No payload",
                "payload_ascii": payload_ascii if payload_ascii else "",
                "service": KNOWN_PORTS.get(pkt[UDP].dport, 'Unknown')
            }
            
            # DNS analysis
            if pkt.haslayer(DNS):
                stats['dns'] += 1
                if pkt.haslayer(DNSQR):
                    packet_info['dns_query'] = pkt[DNSQR].qname.decode('utf-8', errors='ignore')
        
        elif pkt.haslayer(ICMP):
            packet_info = {
                "protocol": "ICMP",
                "src_ip": pkt[IP].src,
                "dst_ip": pkt[IP].dst,
                "src_port": 0,
                "dst_port": 0,
                "flags": "N/A",
                "length": len(pkt),
                "seq": 0,
                "ack": 0,
                "window": 0,
                "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                "payload": "ICMP packet",
                "payload_ascii": "",
                "service": "ICMP"
            }
        
        if packet_info:
            global next_packet_id
            packet_info['id'] = next_packet_id
            next_packet_id += 1
            # Perform security analysis
            packet_info = analyze_security_threats(packet_info, pkt)

            # Prediction
            # Heuristic
            pred_label, pred_score, pred_reasons = predict_malicious(packet_info)
            # Optional ML override/combine
            ml_out = ml_predict_label(packet_info)
            if ml_out is not None:
                ml_label, ml_score = ml_out
                # If ML says malicious, prioritize it; else keep heuristic but record ML
                if ml_label == 'Malicious':
                    pred_label = 'Malicious'
                # Combine scores (simple max)
                pred_score = max(pred_score, int(round((ml_score or 0) * 10)))
                pred_reasons.append('ML model contributed to classification')
            packet_info['prediction'] = pred_label
            packet_info['malicious_score'] = pred_score
            packet_info['prediction_reasons'] = pred_reasons
            
            # Add to security stats if threats found
            if packet_info['threats']:
                security_stats['potential_threats'].extend(packet_info['threats'])
            if packet_info['vulnerabilities']:
                security_stats['vulnerabilities'].extend(packet_info['vulnerabilities'])
            if pred_label == 'Malicious':
                malicious_packets.append(packet_info)
                # Flag for UI notification via queue message
                packet_queue.put({'_notify': f"Malicious packet detected from {packet_info['src_ip']} -> {packet_info['dst_ip']}:{packet_info.get('dst_port')} (score {pred_score})"})
            
            # Keep raw packet for PCAP export with cap
            raw_packets.append(pkt)
            if len(raw_packets) > RAW_PACKETS_LIMIT:
                # keep only most recent
                del raw_packets[:len(raw_packets) - RAW_PACKETS_LIMIT]
            packet_queue.put(packet_info)

def start_sniffing(interface, stop_event, pause_event):
    while not stop_event.is_set():
        try:
            if pause_event.is_set():
                time.sleep(0.1)
                continue
            sniff(iface=interface, prn=handle_packet, store=0, timeout=2)
        except Exception as e:
            packet_queue.put({"error": str(e)})
            time.sleep(1)

def apply_filter(pkt):
    """Apply filters to packet"""
    if filter_settings['src_ip'] and filter_settings['src_ip'] not in pkt.get('src_ip', ''):
        return False
    if filter_settings['dst_ip'] and filter_settings['dst_ip'] not in pkt.get('dst_ip', ''):
        return False
    if filter_settings['port']:
        try:
            port = int(filter_settings['port'])
            if port != pkt.get('src_port', 0) and port != pkt.get('dst_port', 0):
                return False
        except ValueError:
            pass
    if filter_settings['flags'] and filter_settings['flags'].upper() not in pkt.get('flags', ''):
        return False
    return True

def calculate_security_score():
    """Calculate overall network security score (0-100)"""
    if stats['total'] == 0:
        return 100, []
    
    score = 100
    issues = []
    
    # Deduct points for unencrypted traffic
    unencrypted_ratio = (security_stats['unencrypted_http'] + 
                        security_stats['unencrypted_ftp'] + 
                        security_stats['unencrypted_telnet']) / stats['total']
    unencrypted_penalty = min(30, int(unencrypted_ratio * 100))
    score -= unencrypted_penalty
    if unencrypted_penalty > 0:
        issues.append(f"Unencrypted traffic: {unencrypted_ratio*100:.1f}% (-{unencrypted_penalty} points)")
    
    # Deduct points for suspicious ports
    if security_stats['suspicious_ports'] > 0:
        suspicious_penalty = min(20, security_stats['suspicious_ports'])
        score -= suspicious_penalty
        issues.append(f"Suspicious ports detected: {security_stats['suspicious_ports']} (-{suspicious_penalty} points)")
    
    # Deduct points for port scans
    if security_stats['port_scans_detected'] > 0:
        portscan_penalty = min(25, security_stats['port_scans_detected'] * 5)
        score -= portscan_penalty
        issues.append(f"Port scans detected: {security_stats['port_scans_detected']} (-{portscan_penalty} points)")
    
    # Deduct points for SYN floods
    if security_stats['syn_floods_detected'] > 0:
        synflood_penalty = min(25, security_stats['syn_floods_detected'] * 10)
        score -= synflood_penalty
        issues.append(f"SYN floods detected: {security_stats['syn_floods_detected']} (-{synflood_penalty} points)")
    
    # Network health issues
    if network_health['retransmissions'] > stats['total'] * 0.05:  # >5% retransmissions
        health_penalty = 10
        score -= health_penalty
        issues.append(f"High retransmission rate: {network_health['retransmissions']} (-{health_penalty} points)")
    
    return max(0, score), issues

def generate_security_report():
    """Generate comprehensive, ASCII-only security report with reasoning."""
    if stats['total'] == 0:
        return "No packets captured yet"

    score, issues = calculate_security_score()
    total = stats['total']
    tcp_pct = (stats['tcp'] / total * 100) if total > 0 else 0
    udp_pct = (stats['udp'] / total * 100) if total > 0 else 0
    icmp_pct = (stats['icmp'] / total * 100) if total > 0 else 0
    dns_pct = (stats['dns'] / total * 100) if total > 0 else 0
    unencrypted_total = security_stats['unencrypted_http'] + security_stats['unencrypted_ftp'] + security_stats['unencrypted_telnet']
    unencrypted_pct = (unencrypted_total / total * 100) if total > 0 else 0

    if score >= 80:
        risk_level = "LOW"
        risk_reason = "Strong security posture; limited unencrypted traffic and minimal threats detected."
    elif score >= 60:
        risk_level = "MEDIUM"
        risk_reason = "Some risk indicators present (e.g., unencrypted services or minor scans)."
    elif score >= 40:
        risk_level = "HIGH"
        risk_reason = "Multiple risk indicators found (e.g., suspicious ports, scans, retransmissions)."
    else:
        risk_level = "CRITICAL"
        risk_reason = "Severe indicators detected (e.g., SYN floods, credential leakage, widespread unencrypted traffic)."

    # Build report
    line = "=" * 66
    report = [
        line,
        "NETWORK SECURITY ANALYSIS REPORT",
        line,
        f"Security Score: {score}/100",
        f"Overall Risk Level: {risk_level}",
        f"Reason: {risk_reason}",
        "",
        "Traffic Overview:",
        f"  Total Packets: {total}",
        f"  TCP: {stats['tcp']} ({tcp_pct:.1f}%)  UDP: {stats['udp']} ({udp_pct:.1f}%)  ICMP: {stats['icmp']} ({icmp_pct:.1f}%)",
        f"  DNS Queries: {stats['dns']} ({dns_pct:.1f}%)",
        "",
        "Security Indicators:",
        f"  Unencrypted HTTP: {security_stats['unencrypted_http']}  FTP: {security_stats['unencrypted_ftp']}  Telnet: {security_stats['unencrypted_telnet']}  (Total {unencrypted_total} = {unencrypted_pct:.1f}% of traffic)",
        f"  Suspicious Ports Seen: {security_stats['suspicious_ports']}",
        f"  Port Scans Detected: {security_stats['port_scans_detected']}",
        f"  SYN Flood Indicators: {security_stats['syn_floods_detected']}",
        "",
        "Network Health:",
        f"  Retransmissions: {network_health['retransmissions']}  Connection Resets: {network_health['connection_resets']}  Out-of-Order: {network_health['out_of_order']}",
        "",
        "Why this risk level:",
    ]

    if issues:
        for i, item in enumerate(issues, 1):
            report.append(f"  {i}. {item}")
    else:
        report.append("  No significant issues detected during the sampling window.")

    report.extend([
        "",
        "Recent Threat/Vulnerability Highlights:",
    ])

    # De-duplicate and show last items with simple causes
    def uniq_tail(seq):
        seen = set()
        out = []
        for x in reversed(seq):
            if x not in seen:
                seen.add(x)
                out.append(x)
            if len(out) >= 5:
                break
        return list(reversed(out))

    for t in uniq_tail(security_stats['potential_threats']):
        report.append(f"  Threat: {t}")
    for v in uniq_tail(security_stats['vulnerabilities']):
        report.append(f"  Vulnerability: {v}")

    report.extend([
        "",
        "Recommended Actions:",
    ])
    if security_stats['unencrypted_http'] > 0:
        report.append("  - Migrate HTTP endpoints to HTTPS.")
    if security_stats['unencrypted_telnet'] > 0:
        report.append("  - Replace Telnet with SSH.")
    if security_stats['port_scans_detected'] > 0:
        report.append("  - Add firewall rules and rate limits to mitigate scanning.")
    if security_stats['syn_floods_detected'] > 0:
        report.append("  - Enable SYN cookies and review DDoS protections.")
    if network_health['retransmissions'] > 10:
        report.append("  - Investigate latency/congestion and packet loss sources.")
    if len(report) > 0 and report[-1] == "Recommended Actions:":
        report.append("  - No immediate action items; posture appears acceptable.")

    report.append("")
    report.append(line)

    # Save to file
    filename = f"security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    try:
        with open(filename, 'w', encoding='utf-8') as f:
            f.write("\n".join(report))
        return f"Security report saved to {filename}"
    except Exception as e:
        return f"Report generation failed: {str(e)}"

def export_to_csv():
    """Export packets to CSV for forensic analysis"""
    filename = f"packet_capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    try:
        with open(filename, 'w', newline='', encoding='utf-8') as f:
            if not packets:
                f.write('No packets captured')
            else:
                fieldnames = [
                    'id','timestamp','protocol','src_ip','src_port','dst_ip','dst_port','flags','length',
                    'service','risk_level','prediction','malicious_score','dns_query','payload_ascii','payload'
                ]
                writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
                writer.writeheader()
                for pkt in packets:
                    if 'error' not in pkt:
                        row = {k: pkt.get(k, '') for k in fieldnames}
                        writer.writerow(row)
        return f"Exported {len(packets)} packets to {filename}"
    except Exception as e:
        return f"Export failed: {str(e)}"

def export_to_pcap():
    """Export captured raw packets to a PCAP file for Wireshark."""
    if not raw_packets:
        return "No packets available to export"
    filename = f"packet_capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
    try:
        # scapy.wrpcap writes PCAP compatible with Wireshark
        wrpcap(filename, raw_packets)
        return f"Exported {len(raw_packets)} packets to {filename}"
    except Exception as e:
        return f"PCAP export failed: {str(e)}"

def generate_statistics_chart():
    """Generate statistics charts for analytics"""
    if not packets or len(packets) < 2:
        return "Not enough data for charts"
    
    try:
        fig, axes = plt.subplots(2, 2, figsize=(12, 10))
        fig.suptitle('Network Traffic Analytics', fontsize=16)
        
        # Chart 1: Protocol Distribution
        protocols = Counter(pkt.get('protocol', 'Unknown') for pkt in packets if 'error' not in pkt)
        axes[0, 0].pie(protocols.values(), labels=protocols.keys(), autopct='%1.1f%%', startangle=90)
        axes[0, 0].set_title('Protocol Distribution')
        
        # Chart 2: Top 10 Source IPs
        top_src = stats['src_ips'].most_common(10)
        if top_src:
            ips, counts = zip(*top_src)
            axes[0, 1].barh(range(len(ips)), counts)
            axes[0, 1].set_yticks(range(len(ips)))
            axes[0, 1].set_yticklabels(ips, fontsize=8)
            axes[0, 1].set_xlabel('Packet Count')
            axes[0, 1].set_title('Top 10 Source IPs')
        
        # Chart 3: Top 10 Destination Ports
        top_dst_ports = stats['dst_ports'].most_common(10)
        if top_dst_ports:
            ports, counts = zip(*top_dst_ports)
            axes[1, 0].bar(range(len(ports)), counts)
            axes[1, 0].set_xticks(range(len(ports)))
            axes[1, 0].set_xticklabels(ports, rotation=45)
            axes[1, 0].set_ylabel('Packet Count')
            axes[1, 0].set_title('Top 10 Destination Ports')
        
        # Chart 4: TCP Flags Distribution
        flags_data = {k: v for k, v in stats['flags'].items() if k != 'N/A'}
        if flags_data:
            axes[1, 1].bar(flags_data.keys(), flags_data.values())
            axes[1, 1].set_xlabel('TCP Flags')
            axes[1, 1].set_ylabel('Count')
            axes[1, 1].set_title('TCP Flags Distribution')
            axes[1, 1].tick_params(axis='x', rotation=45)
        
        plt.tight_layout()
        filename = f"network_analytics_{datetime.now().strftime('%Y%m%d_%H%M%S')}.png"
        plt.savefig(filename, dpi=150, bbox_inches='tight')
        plt.close()
        return f"Analytics chart saved to {filename}"
    except Exception as e:
        return f"Chart generation failed: {str(e)}"

def generate_security_report_png():
    """Render a PNG summarizing security score, risk reasons, and key indicators."""
    if stats['total'] == 0:
        return "Not enough data for security report"
    try:
        score, issues = calculate_security_score()
        total = stats['total']
        unencrypted_total = security_stats['unencrypted_http'] + security_stats['unencrypted_ftp'] + security_stats['unencrypted_telnet']
        fig, ax = plt.subplots(figsize=(10, 6))
        ax.axis('off')
        lines = []
        lines.append(f"Security Score: {score}/100")
        if score >= 80:
            risk_level = 'LOW'
        elif score >= 60:
            risk_level = 'MEDIUM'
        elif score >= 40:
            risk_level = 'HIGH'
        else:
            risk_level = 'CRITICAL'
        lines.append(f"Overall Risk Level: {risk_level}")
        lines.append("")
        lines.append(f"Total Packets: {total}")
        lines.append(f"Unencrypted traffic (count): {unencrypted_total}")
        lines.append(f"Suspicious Ports: {security_stats['suspicious_ports']}")
        lines.append(f"Port Scans: {security_stats['port_scans_detected']}")
        lines.append(f"SYN Flood Indicators: {security_stats['syn_floods_detected']}")
        lines.append("")
        lines.append("Why this risk level:")
        if issues:
            for i, item in enumerate(issues[:6], 1):
                lines.append(f"  {i}. {item}")
        else:
            lines.append("  No significant issues detected during the sampling window.")
        text = "\n".join(lines)
        ax.text(0.02, 0.98, text, va='top', ha='left', fontsize=10, family='monospace')
        filename = f"security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.png"
        fig.savefig(filename, dpi=150, bbox_inches='tight')
        plt.close(fig)
        return f"Security report image saved to {filename}"
    except Exception as e:
        return f"Security report image failed: {str(e)}"

def setup_gui():
    dpg.create_context()
    dpg.create_viewport(title="Cybersecurity Packet Analyzer", width=1200, height=700)
    
    with dpg.window(label="Packet Sniffer & Analyzer", width=1180, height=680, pos=(10,10)):
        # Control Panel
        with dpg.group(horizontal=True):
            dpg.add_button(label="Start", width=80, callback=lambda: on_start())
            dpg.add_button(label="Pause", width=80, tag="pause_btn", callback=lambda: on_pause_resume())
            dpg.add_button(label="Stop", width=80, callback=lambda: on_stop())
            dpg.add_text("Status: Stopped", tag="status_text")
            dpg.add_spacer(width=20)
            dpg.add_text("Elapsed: 00:00:00", tag="timer_text")
            dpg.add_spacer(width=20)
            dpg.add_button(label="Security Report (TXT)", width=160, callback=lambda: show_message(generate_security_report()))
            dpg.add_button(label="Security Report (PNG)", width=160, callback=lambda: show_message(generate_security_report_png()))
            dpg.add_spacer(width=20)
            dpg.add_checkbox(label="Use ML model", tag="ml_toggle", callback=on_toggle_ml)
            dpg.add_spacer(width=10)
            dpg.add_input_int(label="Raw Packet Limit", tag="raw_cap", default_value=RAW_PACKETS_LIMIT, min_value=100, max_value=100000, step=100, width=160, callback=on_change_raw_cap)
            dpg.add_spacer(width=10)
            dpg.add_button(label="Import PCAP (Analyze Only)", width=210, callback=lambda: dpg.show_item('pcap_dialog'))
        dpg.add_separator()
        # Statistics Panel
        with dpg.group(horizontal=True):
            with dpg.group():
                dpg.add_text("Total Packets: 0", tag="packet_count")
                dpg.add_text("TCP: 0 | UDP: 0", tag="protocol_count")
                dpg.add_text("Unique Source IPs: 0", tag="unique_src_ips")
                dpg.add_text("Unique Dest IPs: 0", tag="unique_dst_ips")
                dpg.add_text("Malicious Detected: 0", tag="malicious_count")
            
            dpg.add_spacer(width=50)
            
            # Export Buttons
            with dpg.group():
                dpg.add_button(label="Export to CSV", callback=lambda: show_message(export_to_csv()), width=150)
                dpg.add_button(label="Export to PCAP", callback=lambda: show_message(export_to_pcap()), width=150)
                dpg.add_button(label="Generate Analytics", callback=lambda: show_message(generate_statistics_chart()), width=150)
                dpg.add_button(label="Clear Filters", callback=clear_filters, width=150)
                dpg.add_button(label="Clear Packets", callback=clear_packets_to_history, width=150)
        
        dpg.add_separator()
        
        # Filter Panel
        dpg.add_text("Filters (leave empty to show all):", color=(255, 255, 0))
        with dpg.group(horizontal=True):
            dpg.add_input_text(label="Source IP", tag="filter_src_ip", width=150, callback=update_filter)
            dpg.add_input_text(label="Dest IP", tag="filter_dst_ip", width=150, callback=update_filter)
            dpg.add_input_text(label="Port", tag="filter_port", width=100, callback=update_filter)
            dpg.add_input_text(label="Flags (e.g., S, A)", tag="filter_flags", width=120, callback=update_filter)
        
        dpg.add_separator()
        
        # Packet Lists - All vs Malicious
        with dpg.tab_bar():
            with dpg.tab(label="All Packets"):
                dpg.add_text("Captured Packets:", color=(0, 255, 255))
                dpg.add_listbox(items=[], num_items=18, width=1160, tag="packet_list_all", callback=lambda s,a,u: show_packet_details('all', a))
            with dpg.tab(label="Malicious"):
                dpg.add_text("Flagged as Malicious:", color=(255, 100, 100))
                dpg.add_listbox(items=[], num_items=18, width=1160, tag="packet_list_mal", callback=lambda s,a,u: show_packet_details('mal', a))
            with dpg.tab(label="History"):
                dpg.add_text("Session History (this run only):", color=(200, 200, 0))
                dpg.add_listbox(items=[], num_items=10, width=1160, tag="history_list", callback=show_history_details)

        # File dialog for PCAP
        with dpg.file_dialog(directory_selector=False, show=False, callback=on_pcap_selected, tag='pcap_dialog', width=700, height=400):
            dpg.add_file_extension(".pcap", color=(0, 200, 255, 255))
    
    dpg.setup_dearpygui()
    dpg.show_viewport()

def show_message(message):
    """Display a message window"""
    with dpg.window(label="Message", modal=True, width=400, height=150, pos=[400, 275], tag="msg_window"):
        dpg.add_text(message)
        dpg.add_button(label="OK", width=100, callback=lambda: dpg.delete_item("msg_window"))

def show_notification(text):
    """Non-modal notification window that can be dismissed"""
    with dpg.window(label="Notification", modal=False, width=420, height=120, pos=[380, 50], tag=f"notif_{time.time()}") as win:
        dpg.add_text(text)
        dpg.add_button(label="Dismiss", callback=lambda s,a,u: dpg.delete_item(win))

def on_toggle_ml():
    """Enable/disable ML model usage; attempt to load model once when enabling."""
    value = dpg.get_value('ml_toggle')
    ml_settings['enabled'] = bool(value)
    if ml_settings['enabled']:
        if ml_settings['model'] is None:
            try:
                import importlib
                joblib_mod = importlib.import_module('joblib')
                joblib_load = getattr(joblib_mod, 'load', None)
                if joblib_load is None:
                    raise ImportError('joblib.load not found')
            except Exception:
                show_message("joblib not available; install scikit-learn and joblib to use ML model.")
                ml_settings['enabled'] = False
                return
            if not os.path.exists(ml_settings['model_path']):
                show_message(f"Model file not found: {ml_settings['model_path']}")
                ml_settings['enabled'] = False
                return
            try:
                ml_settings['model'] = joblib_load(ml_settings['model_path'])
                show_message("ML model loaded and enabled.")
            except Exception as e:
                ml_settings['enabled'] = False
                show_message(f"Failed to load ML model: {e}")

def on_change_raw_cap():
    """Update the cap for raw_packets storage."""
    global RAW_PACKETS_LIMIT
    val = dpg.get_value('raw_cap')
    try:
        RAW_PACKETS_LIMIT = max(100, int(val))
    except Exception:
        pass
    # Enforce immediately
    if len(raw_packets) > RAW_PACKETS_LIMIT:
        del raw_packets[:len(raw_packets) - RAW_PACKETS_LIMIT]

def on_pcap_selected(sender, app_data):
    """Import PCAP and analyze offline (no live sniff)."""
    # app_data contains 'file_path_name'
    path = app_data.get('file_path_name') if isinstance(app_data, dict) else None
    if not path or not os.path.exists(path):
        show_message("Invalid file selected")
        return
    try:
        pkts = rdpcap(path)
    except Exception as e:
        show_message(f"Failed to read PCAP: {e}")
        return
    # Reset current state to analyze-only mode
    global imported_mode, packets, malicious_packets, raw_packets, stats, security_stats, network_health, threat_tracker, next_packet_id
    imported_mode = True
    packets.clear()
    malicious_packets.clear()
    raw_packets.clear()
    next_packet_id = 1
    # Reset stats
    stats = {
        'total': 0,
        'tcp': 0,
        'udp': 0,
        'icmp': 0,
        'dns': 0,
        'http': 0,
        'https': 0,
        'src_ips': Counter(),
        'dst_ips': Counter(),
        'src_ports': Counter(),
        'dst_ports': Counter(),
        'flags': Counter(),
        'retransmissions': 0,
        'bandwidth': 0
    }
    security_stats = {
        'unencrypted_http': 0,
        'unencrypted_ftp': 0,
        'unencrypted_telnet': 0,
        'suspicious_ports': 0,
        'port_scans_detected': 0,
        'syn_floods_detected': 0,
        'malformed_packets': 0,
        'dns_queries': 0,
        'potential_threats': [],
        'vulnerabilities': []
    }
    network_health = {
        'packet_loss_indicators': 0,
        'retransmissions': 0,
        'out_of_order': 0,
        'duplicate_acks': 0,
        'zero_window': 0,
        'connection_resets': 0,
        'latency_issues': []
    }
    threat_tracker = {
        'syn_packets': defaultdict(lambda: {'count': 0, 'last_seen': None, 'ports': set()}),
        'connection_attempts': defaultdict(lambda: {'count': 0, 'last_seen': None}),
        'bandwidth_per_ip': defaultdict(int),
        'tcp_sequences': defaultdict(set)
    }
    # Process packets via handle_packet, but ensure we add to raw_packets
    count = 0
    for spkt in pkts:
        try:
            handle_packet(spkt)
            count += 1
            if len(raw_packets) > RAW_PACKETS_LIMIT:
                del raw_packets[:len(raw_packets) - RAW_PACKETS_LIMIT]
        except Exception:
            continue
    show_message(f"Imported and analyzed {count} packets from: {os.path.basename(path)}")

def clear_filters():
    """Clear all filters"""
    filter_settings['src_ip'] = ''
    filter_settings['dst_ip'] = ''
    filter_settings['port'] = ''
    filter_settings['flags'] = ''
    dpg.set_value("filter_src_ip", "")
    dpg.set_value("filter_dst_ip", "")
    dpg.set_value("filter_port", "")
    dpg.set_value("filter_flags", "")

def update_filter():
    """Update filter settings from GUI"""
    filter_settings['src_ip'] = dpg.get_value("filter_src_ip")
    filter_settings['dst_ip'] = dpg.get_value("filter_dst_ip")
    filter_settings['port'] = dpg.get_value("filter_port")
    filter_settings['flags'] = dpg.get_value("filter_flags")

def show_packet_details(list_kind, selected_text):
    """Open a rich detail window for the selected packet."""
    tag = "packet_list_all" if list_kind == 'all' else "packet_list_mal"
    items = dpg.get_item_configuration(tag)["items"]

    try:
        index = items.index(selected_text)
        # Map index to the corresponding packet using current_view
        filtered_packets = current_view['all'] if list_kind == 'all' else current_view['mal']

        if index < len(filtered_packets):
            pkt = filtered_packets[index]
            with dpg.window(label="Packet Forensic Details", modal=True, width=860, height=560, pos=[200, 100]) as wnd:
                with dpg.tab_bar() as tb:
                    with dpg.tab(label="Summary"):
                        summary = []
                        if "error" in pkt:
                            summary.append(f"Error: {pkt['error']}")
                        else:
                            summary.extend([
                                f"ID: #{pkt.get('id','N/A')}",
                                f"Timestamp: {pkt.get('timestamp','')}",
                                f"Protocol: {pkt.get('protocol','')}",
                                f"Prediction: {pkt.get('prediction','N/A')} (score {pkt.get('malicious_score',0)})",
                                f"Source: {pkt.get('src_ip','')}:{pkt.get('src_port','')}",
                                f"Destination: {pkt.get('dst_ip','')}:{pkt.get('dst_port','')}",
                                f"Service: {pkt.get('service','')}",
                                f"Flags: {pkt.get('flags','')}",
                                f"Length: {pkt.get('length','')} bytes",
                                f"Risk: {pkt.get('risk_level','LOW')}",
                            ])
                        dpg.add_input_text(multiline=True, readonly=True, width=820, height=140, default_value="\n".join(summary))
                        if pkt.get('prediction_reasons'):
                            dpg.add_text("Reasons:")
                            dpg.add_input_text(multiline=True, readonly=True, width=820, height=80, default_value="\n - " + "\n - ".join(pkt['prediction_reasons']))
                    with dpg.tab(label="Headers"):
                        headers_text = []
                        for k in ["seq","ack","window","dns_query"]:
                            if k in pkt and pkt[k] not in (None, '', 0):
                                headers_text.append(f"{k}: {pkt[k]}")
                        dpg.add_input_text(multiline=True, readonly=True, width=820, height=200, default_value="\n".join(headers_text) or "No extra headers")
                    with dpg.tab(label="Payload (ASCII)"):
                        dpg.add_input_text(multiline=True, readonly=True, width=820, height=300, default_value=pkt.get('payload_ascii','') or '[No ASCII payload]')
                    with dpg.tab(label="Payload (Hex)"):
                        payload_hex = pkt.get('payload','')
                        if isinstance(payload_hex, bytes):
                            try:
                                payload_hex = payload_hex.hex()
                            except Exception:
                                payload_hex = str(payload_hex)
                        dpg.add_input_text(multiline=True, readonly=True, width=820, height=300, default_value=payload_hex or '[No Hex payload]')
                dpg.add_separator()
                dpg.add_button(label="Close", width=100, callback=lambda s,a,u: dpg.delete_item(wnd))
    except (ValueError, IndexError):
        pass

def clear_packets_to_history():
    """Clear current packets but store a snapshot in session history."""
    if not packets and not malicious_packets:
        show_message("Nothing to clear")
        return
    snapshot = {
        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'count_all': len(packets),
        'count_mal': len(malicious_packets),
        'packets': list(packets),
        'malicious_packets': list(malicious_packets),
        'stats': {
            'total': stats['total'], 'tcp': stats['tcp'], 'udp': stats['udp'], 'icmp': stats['icmp'], 'dns': stats['dns']
        }
    }
    session_history.append(snapshot)
    packets.clear()
    malicious_packets.clear()
    raw_packets.clear()
    dpg.configure_item('packet_list_all', items=[])
    dpg.configure_item('packet_list_mal', items=[])
    # Update history list UI
    items = [f"{i+1}. {s['timestamp']} | packets={s['count_all']} malicious={s['count_mal']}" for i, s in enumerate(session_history)]
    dpg.configure_item('history_list', items=items)
    show_message("Packets moved to history")

def show_history_details(sender, app_data, user_data):
    selected = app_data
    items = dpg.get_item_configuration('history_list')['items']
    try:
        index = items.index(selected)
        s = session_history[index]
        text = [
            f"Timestamp: {s['timestamp']}",
            f"All packets: {s['count_all']}",
            f"Malicious: {s['count_mal']}",
            f"Stats: total={s['stats']['total']} tcp={s['stats']['tcp']} udp={s['stats']['udp']} icmp={s['stats']['icmp']} dns={s['stats']['dns']}"
        ]
        with dpg.window(label="Session Snapshot", modal=True, width=700, height=300, pos=[250, 200]) as wnd:
            dpg.add_input_text(multiline=True, readonly=True, width=660, height=220, default_value="\n".join(text))
            dpg.add_button(label="Close", width=100, callback=lambda s,a,u: dpg.delete_item(wnd))
    except (ValueError, IndexError):
        pass
            
def format_elapsed(seconds: float) -> str:
    if seconds < 0:
        seconds = 0
    m, s = divmod(int(seconds), 60)
    h, m = divmod(m, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"

def on_start():
    global sniff_thread
    if timer_state['running']:
        return
    # Start/resume timer
    timer_state['running'] = True
    timer_state['start_time'] = datetime.now()
    dpg.set_value("status_text", "Status: Running")
    dpg.configure_item("pause_btn", label="Pause")
    # Resume sniffing
    pause_event.clear()
    if not (sniff_thread and sniff_thread.is_alive()):
        stop_event.clear()
        sniff_thread = threading.Thread(target=start_sniffing, args=(on_start.interface, stop_event, pause_event), daemon=True)
        sniff_thread.start()

def on_pause_resume():
    if not timer_state['running']:
        return
    if not pause_event.is_set():
        # Pause
        pause_event.set()
        # accumulate elapsed
        if timer_state['start_time']:
            timer_state['elapsed'] += (datetime.now() - timer_state['start_time']).total_seconds()
        timer_state['start_time'] = None
        dpg.configure_item("pause_btn", label="Resume")
        dpg.set_value("status_text", "Status: Paused")
    else:
        # Resume
        pause_event.clear()
        timer_state['start_time'] = datetime.now()
        dpg.configure_item("pause_btn", label="Pause")
        dpg.set_value("status_text", "Status: Running")

def on_stop():
    global sniff_thread
    # Stop sniffing and timer
    stop_event.set()
    pause_event.set()
    timer_state['running'] = False
    if timer_state['start_time']:
        timer_state['elapsed'] += (datetime.now() - timer_state['start_time']).total_seconds()
    timer_state['start_time'] = None
    dpg.set_value("status_text", "Status: Stopped")
    dpg.configure_item("pause_btn", label="Pause")
    if sniff_thread and sniff_thread.is_alive():
        sniff_thread.join(timeout=2)
    sniff_thread = None

def run_app(interface):
    # Stash interface for callbacks
    on_start.interface = interface
    setup_gui()
    
    while dpg.is_dearpygui_running():
        try:
            while True:
                pkt_info = packet_queue.get_nowait()
                if '_notify' in pkt_info:
                    show_notification(pkt_info['_notify'])
                elif 'error' not in pkt_info:
                    packets.append(pkt_info)
                    
                    # Update statistics
                    stats['total'] += 1
                    if pkt_info['protocol'] == 'TCP':
                        stats['tcp'] += 1
                        stats['flags'][pkt_info['flags']] += 1
                    elif pkt_info['protocol'] == 'UDP':
                        stats['udp'] += 1
                    
                    stats['src_ips'][pkt_info['src_ip']] += 1
                    stats['dst_ips'][pkt_info['dst_ip']] += 1
                    stats['src_ports'][pkt_info['src_port']] += 1
                    stats['dst_ports'][pkt_info['dst_port']] += 1
                    if pkt_info.get('prediction') == 'Malicious':
                        dpg.set_value('malicious_count', f"Malicious Detected: {len(malicious_packets)}")
                    
                    # Keep packet list manageable
                    if len(packets) > MAX_LINES:
                        packets[:] = packets[-MAX_LINES:]
        except queue.Empty:
            pass
        
        # Update display with filtered packets (All)
        filtered = [pkt for pkt in packets if apply_filter(pkt)]
        current_view['all'] = filtered[-100:]  # keep exact mapping to items list
        lines_all = [
            f"#{pkt.get('id','?')} [{pkt['protocol']}] {pkt['timestamp']} | {pkt['src_ip']}:{pkt['src_port']} -> {pkt['dst_ip']}:{pkt['dst_port']} | {pkt.get('prediction','')} | Flags: {pkt['flags']} | Len: {pkt['length']}"
            for pkt in current_view['all']
        ]
        dpg.configure_item("packet_list_all", items=lines_all)
        
        # Update malicious-only list
        current_view['mal'] = malicious_packets[-100:]
        lines_mal = [
            f"#{pkt.get('id','?')} [{pkt['protocol']}] {pkt['timestamp']} | {pkt['src_ip']}:{pkt['src_port']} -> {pkt['dst_ip']}:{pkt['dst_port']} | score {pkt.get('malicious_score',0)}"
            for pkt in current_view['mal']
        ]
        dpg.configure_item("packet_list_mal", items=lines_mal)
        
        # Update statistics display
        dpg.set_value("packet_count", f"Total Packets: {stats['total']}")
        dpg.set_value("protocol_count", f"TCP: {stats['tcp']} | UDP: {stats['udp']}")
        dpg.set_value("unique_src_ips", f"Unique Source IPs: {len(stats['src_ips'])}")
        dpg.set_value("unique_dst_ips", f"Unique Dest IPs: {len(stats['dst_ips'])}")
        # Update timer text
        if timer_state['running']:
            elapsed = timer_state['elapsed']
            if timer_state['start_time']:
                elapsed += (datetime.now() - timer_state['start_time']).total_seconds()
            dpg.set_value("timer_text", f"Elapsed: {format_elapsed(elapsed)}")
        
        dpg.render_dearpygui_frame()
        time.sleep(POLL_INTERVAL)
        
    on_stop()
    dpg.destroy_context()

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python gui_sniffer.py <interface>")
        sys.exit(1)
    run_app(sys.argv[1])
