# ExSIEM Sample Data

Upload these files via **Settings → File Upload** or send via syslog to test the full pipeline.

## attack-scenario.log

A realistic multi-stage attack that triggers 12+ out-of-box correlation rules:

1. **Reconnaissance**: Port scanning from 198.51.100.99
2. **Brute Force**: 7 failed SSH logins from 203.0.113.42 (triggers brute force rule)
3. **Initial Access**: SQL injection via sqlmap, path traversal, Shellshock
4. **Persistence**: Backdoor account created and added to sudo group
5. **Lateral Movement**: SSH from compromised host to database server
6. **Credential Access**: `/etc/shadow` read, Mimikatz execution
7. **Defense Evasion**: Encoded PowerShell execution
8. **Exfiltration**: 324MB data transfer to external host
9. **Impact**: Shadow copy deletion + ransomware encryption (1,247 files)
10. **Log Clearing**: Windows audit log cleared (EventID 1102)

### Formats included
- Linux auth.log (sshd, sudo, su, useradd)
- Apache/Nginx access logs (SQLi, path traversal)
- JSON structured logs (firewall, EDR, DLP, AV)
- Windows Event Log (EventID 4625, 4720, 4732, 4688, 1102)

### Expected results after upload
- 5+ critical alerts
- 2+ auto-created offenses
- Multiple MITRE ATT&CK technique matches
- Cross-case artifact correlation (203.0.113.42 and 198.51.100.99 linked)

### Syslog testing
```bash
# Send each line via syslog UDP
while IFS= read -r line; do
  echo "$line" | nc -u -w0 localhost 5514
done < samples/attack-scenario.log
```
