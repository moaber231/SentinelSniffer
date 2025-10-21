# Packet Sniffer Enhancements - Cybersecurity Analytics

## New Features Added

### 1. **Enhanced Packet Capture**
- ? Now captures both TCP and UDP packets
- ? Properly extracts payload data using `Raw` layer
- ? Includes millisecond precision timestamps
- ? Protocol identification (TCP/UDP)

### 2. **Real-time Statistics Dashboard**
- Total packet count
- TCP vs UDP packet counts
- Unique source IP addresses
- Unique destination IP addresses
- TCP flags distribution
- Port usage statistics

### 3. **Advanced Filtering System**
- **Source IP Filter**: Filter packets by source IP (partial match supported)
- **Destination IP Filter**: Filter packets by destination IP
- **Port Filter**: Show packets with specific source or destination port
- **Flags Filter**: Filter TCP packets by flags (S=SYN, A=ACK, F=FIN, etc.)
- Real-time filter application
- Clear filters button

### 4. **Forensic Analysis Tools**

#### CSV Export
- Export all captured packets to CSV format
- Includes all packet fields: timestamp, protocol, IPs, ports, flags, length, payload
- Filename format: `packet_capture_YYYYMMDD_HHMMSS.csv`
- Perfect for forensic analysis in Excel, Splunk, or other tools

#### Analytics Charts
Generates comprehensive PNG charts with 4 visualizations:
1. **Protocol Distribution** (Pie Chart) - TCP vs UDP traffic
2. **Top 10 Source IPs** (Bar Chart) - Most active source addresses
3. **Top 10 Destination Ports** (Bar Chart) - Most targeted services
4. **TCP Flags Distribution** (Bar Chart) - Attack pattern detection

Filename format: `network_analytics_YYYYMMDD_HHMMSS.png`

### 5. **Enhanced GUI**
- Larger window (1200x700) for better visibility
- Color-coded elements
- Detailed packet display with protocol, timestamp, and flags
- Forensic packet details window with complete information
- Professional cybersecurity-focused design

## Usage Instructions

### 1. Install Dependencies
First, install matplotlib (added to requirements.txt):
```powershell
.\create_venv.ps1 -Recreate -InstallNpcap
```

Or if venv already exists:
```powershell
.\.venv\Scripts\Activate.ps1
pip install matplotlib
```

### 2. Run the Sniffer
```powershell
python Sniffer.py <interface_name>
# Example: python Sniffer.py Ethernet
```

### 3. Use Filters
- Type in any filter field to narrow down packets
- Leave empty to show all packets
- Filters apply in real-time
- Click "Clear Filters" to reset

### 4. Export Data
- **Export to CSV**: Click to save all packets for forensic analysis
- **Generate Analytics**: Click to create visual analytics charts
- Files are saved in the current directory

## Cybersecurity Use Cases

### 1. **Threat Detection**
- Monitor for suspicious TCP flags (SYN floods, FIN scans)
- Identify unusual port access patterns
- Detect data exfiltration via payload analysis

### 2. **Network Forensics**
- CSV export for timeline analysis
- Payload inspection for malware signatures
- Communication pattern analysis

### 3. **Incident Response**
- Filter by attacker IP
- Track specific ports/services
- Export evidence for reporting

### 4. **Security Monitoring**
- Real-time statistics for anomaly detection
- Port scanning detection
- Protocol distribution analysis

### 5. **Compliance & Auditing**
- Complete packet logging with timestamps
- Exportable reports (CSV)
- Visual analytics for management

## Filter Examples

### Detect SSH Brute Force
- Port: `22`
- Flags: `S` (SYN flags)
- Watch for high packet counts from single source IP

### Monitor Web Traffic
- Port: `80` or `443`
- Check destination IPs for known malicious servers

### Identify Port Scans
- Filter by source IP
- Watch for rapid connections to multiple ports
- Look for SYN flags without completing handshake

### DNS Query Monitoring
- Port: `53`
- Protocol: UDP
- Check for DNS tunneling patterns

## Technical Details

### Fixed Issues
1. ? Payload now properly captured using `Raw` layer
2. ? Support for both TCP and UDP protocols
3. ? Proper timestamp formatting
4. ? Filter application works correctly
5. ? Window not fullscreen, centered properly

### Statistics Tracked
- Total packets captured
- Protocol counts (TCP/UDP)
- IP address frequency (source/destination)
- Port usage patterns
- TCP flags distribution

### Export Formats
- **CSV**: Tab-delimited, UTF-8 encoded
- **PNG**: 150 DPI, 12x10 inch charts
- Both timestamped for version control

## Tips for Best Results

1. **Run as Administrator** - Required for packet capture on Windows
2. **Install Npcap** - Essential for Windows packet capture
3. **Start with filters** - Reduce noise in busy networks
4. **Regular exports** - Save data periodically for analysis
5. **Monitor statistics** - Watch for unusual patterns in real-time

## Future Enhancement Ideas
- PCAP file import/export
- Geolocation of IP addresses
- Real-time alerts for suspicious patterns
- Packet payload search
- Session reconstruction
- Integration with threat intelligence feeds
