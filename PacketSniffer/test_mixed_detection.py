import unittest
from datetime import datetime

from Sniffer import predict_malicious


def ts():
    return datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]


class TestMixedTrafficDetection(unittest.TestCase):
    def make_pkt(self, **overrides):
        base = {
            'protocol': 'TCP',
            'src_ip': '192.168.1.10',
            'dst_ip': '192.168.1.20',
            'src_port': 12345,
            'dst_port': 80,
            'flags': 'PA',
            'length': 400,
            'timestamp': ts(),
            'payload': '',
            'payload_ascii': 'GET /index.html HTTP/1.1',
            'service': 'HTTP',
            'risk_level': 'LOW',
        }
        base.update(overrides)
        return base

    def test_malicious_hidden_in_benign(self):
        # Benign samples
        benign = [
            self.make_pkt(dst_port=443, payload_ascii='hello'),
            self.make_pkt(dst_port=53, protocol='UDP', flags='N/A', payload_ascii=''),
            self.make_pkt(dst_port=80, payload_ascii='GET / HTTP/1.1'),
        ]
        # Malicious-like samples hidden among benign
        malicious_like = [
            self.make_pkt(dst_port=23, payload_ascii='login: root password=1234', risk_level='MEDIUM'),
            self.make_pkt(dst_port=31337, flags='S', payload_ascii=''),
            self.make_pkt(dst_port=8088, flags='S', length=1600, payload_ascii=''),
        ]

        packets = benign[:1] + malicious_like[:1] + benign[1:2] + malicious_like[1:2] + benign[2:] + malicious_like[2:]

        labels = []
        for p in packets:
            label, score, reasons = predict_malicious(p)
            labels.append(label)

        # Ensure at least the malicious-like samples are not all labeled Benign
        self.assertTrue(any(l in ('Suspicious', 'Malicious') for l in labels), "No suspicious/malicious labels detected")
        # Each malicious-like packet should get a non-zero score
        for p in malicious_like:
            label, score, _ = predict_malicious(p)
            self.assertGreater(score, 0)


if __name__ == '__main__':
    unittest.main()
