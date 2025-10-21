# SentinelSniffer

A DearPyGui-based packet sniffer with analytics, security heuristics, a polished report, and export to Wireshark.

## Features
- Start/Pause/Stop controls with an elapsed timer
- Heuristic prediction of malicious packets, dedicated "Malicious" tab and notifications
- Scrollable, tabbed packet detail view (Summary, Headers, Payload ASCII/Hex)
- Export to CSV and PCAP (Wireshark-compatible)
- Generate analytics images and a reasoned, ASCII-only security report
- Basic filters for IP, port, and flags
- Unique packet IDs in list entries for unambiguous selection
- Configurable cap for stored raw packets to control memory
- Optional ML classification (scikit-learn/joblib) when a model file is available
- Import PCAP (analyze only) via a file dialog

## Prerequisites
- Windows with Npcap (or WinPcap) for Scapy
- Linux with libpcap; run with sudo to capture
- Python 3.9+

## Setup
```
# from repo root
powershell -ExecutionPolicy Bypass -File .\create_venv.ps1
pip install -r requirements.txt
```

## Run
```
# Use your interface name, e.g. "Ethernet" or "Wi-Fi"
.\run_sniffer.bat "Ethernet"
```
Or directly:
```
python Sniffer.py "Ethernet"
```

On Linux, use interface names like "eth0", "wlan0" and run with sudo:
```
sudo python3 Sniffer.py "eth0"
```

## Notes
- Administrative privileges may be required to capture packets.
- The malicious prediction is heuristic and intended for triage, not definitive classification.

## Export to Wireshark
Use the "Export to PCAP" button in the UI to save captured packets as a .pcap file and open in Wireshark.

## Import PCAP (Analyze Only)
Use the "Import PCAP (Analyze Only)" button, select a .pcap file. The app resets current state and analyzes only that capture without starting live sniffing.

## Optional ML Classification
- Toggle "Use ML model" in the header to enable.
- Place your trained model at `models/sentinel_model.joblib`.
- Install optional deps:
```
.venv\Scripts\python -m pip install scikit-learn joblib
```
On Linux:
```
python3 -m pip install scikit-learn joblib
```

## Testing
Run the included tests (no live capture required):
```
.venv\Scripts\python -m unittest PacketSniffer.test_mixed_detection -v
```
On Linux:
```
python3 -m unittest PacketSniffer.test_mixed_detection -v
```

## Tips
- If CSV shows only headers, ensure packets were captured and that you aren¢t exporting immediately after start. The export now includes both ASCII and hex payload fields.
- Security reports are available as TXT and PNG.
- Use Clear Packets to move the current session into the History tab for quick summaries during this run.

## License
MIT

## Contributing
Issues and PRs are welcome. Please keep contributions ASCII-only for report/UI text to ensure compatibility across terminals.