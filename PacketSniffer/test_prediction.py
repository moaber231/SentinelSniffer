"""Minimal sanity tests for prediction heuristics without capture."""
from datetime import datetime

from Sniffer import predict_malicious


def make_pkt(**overrides):
    base = {
        'protocol': 'TCP',
        'src_ip': '10.0.0.5',
        'dst_ip': '10.0.0.8',
        'src_port': 1234,
        'dst_port': 80,
        'flags': 'PA',
        'length': 300,
        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3],
        'payload': '',
        'payload_ascii': 'POST /login password=secret',
        'service': 'HTTP',
        'risk_level': 'MEDIUM',
    }
    base.update(overrides)
    return base


def run():
    pkt = make_pkt()
    label, score, reasons = predict_malicious(pkt)
    print('Label:', label)
    print('Score:', score)
    print('Reasons:', reasons)

    pkt2 = make_pkt(dst_port=443, payload_ascii='hello', flags='A', risk_level='LOW')
    label2, score2, reasons2 = predict_malicious(pkt2)
    print('Label2:', label2, 'Score2:', score2)


if __name__ == '__main__':
    run()
