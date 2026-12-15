# ATT&CK mapping (lab traffic from my own Kali VM)

| Observed | Evidence in the logs | Technique | Why |
|---|---|---|---|
| nmap -sV scan | Cowrie connect with no client version; burst of GETs on the HTTP pot | T1595 Active Scanning (Reconnaissance) | Probes services before any access. Assumes an outside attacker |
| hydra password list | 6 failures in about 1 s (Cowrie); 7 in 42 ms (SSH pot) | T1110.001 Password Guessing (Credential Access) | Tries a list of passwords against one account, root |
| Successful Cowrie login | cowrie.login.success | T1078 Valid Accounts (Initial Access) | Gets in with a password the server accepts (a decoy account here) |
| Commands in the fake shell | whoami, uname -a, cat /etc/passwd | T1059.004 Unix Shell (Execution) | Runs commands through a shell |
| What those commands look for | same three commands | T1033, T1082, T1087.001 (Discovery) | Current user, system details, local accounts |