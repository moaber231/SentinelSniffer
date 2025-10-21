import unittest
from collections import Counter

from scapy.all import IP, UDP, TCP, Raw

import Sniffer as S


def reset_state():
    # Reset queues and containers
    while not S.packet_queue.empty():
        try:
            S.packet_queue.get_nowait()
        except Exception:
            break
    S.packets.clear()
    S.malicious_packets.clear()
    S.raw_packets.clear()
    S.current_view['all'] = []
    S.current_view['mal'] = []
    S.next_packet_id = 1
    # Reset stats
    S.stats = {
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
    S.security_stats = {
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
    S.network_health = {
        'packet_loss_indicators': 0,
        'retransmissions': 0,
        'out_of_order': 0,
        'duplicate_acks': 0,
        'zero_window': 0,
        'connection_resets': 0,
        'latency_issues': []
    }
    # threat_tracker used by security analysis
    from collections import defaultdict
    S.threat_tracker = {
        'syn_packets': defaultdict(lambda: {'count': 0, 'last_seen': None, 'ports': set()}),
        'connection_attempts': defaultdict(lambda: {'count': 0, 'last_seen': None}),
        'bandwidth_per_ip': defaultdict(int),
        'tcp_sequences': defaultdict(set)
    }


class TestRiskCategories(unittest.TestCase):
    def drain_packets(self, expected):
        out = []
        while len(out) < expected:
            item = S.packet_queue.get()
            if isinstance(item, dict) and item.get('protocol'):
                out.append(item)
        return out

    def test_100_each_risk_category(self):
        reset_state()

        def low_pkt(i):
            return IP(src=f"10.0.0.{i%254+1}", dst=f"10.0.1.{(i*2)%254+1}")/UDP(sport=20000+i%100, dport=9000+i%100)/Raw(load=b'hello')

        def med_pkt(i):
            # Unencrypted HTTP (port 80) but no sensitive payload
            return IP(src=f"10.1.0.{i%254+1}", dst=f"10.1.1.{(i*3)%254+1}")/TCP(sport=30000+i%100, dport=80, flags='A')

        def critical_pkt(i):
            # Suspicious/backdoor port triggers threat -> CRITICAL
            return IP(src=f"10.2.0.{i%254+1}", dst=f"10.2.1.{(i*5)%254+1}")/TCP(sport=40000+i%100, dport=31337, flags='S')

        N = 100
        for i in range(N):
            S.handle_packet(low_pkt(i))
        for i in range(N):
            S.handle_packet(med_pkt(i))
        for i in range(N):
            S.handle_packet(critical_pkt(i))

        pkts = self.drain_packets(3*N)
        counts = Counter(p.get('risk_level','LOW') for p in pkts)

        # We expect at least N CRITICAL and N MEDIUM; LOW may be >= N depending on traffic
        self.assertGreaterEqual(counts.get('CRITICAL', 0), N)
        self.assertGreaterEqual(counts.get('MEDIUM', 0), N)
        self.assertGreaterEqual(counts.get('LOW', 0), N)


if __name__ == '__main__':
    unittest.main()
