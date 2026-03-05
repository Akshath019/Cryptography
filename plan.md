# NIST Hacking Case — Digital Forensics Project Plan

## Case Overview

| Field         | Details                                                        |
|---------------|----------------------------------------------------------------|
| **Case**      | NIST Hacking Case                                              |
| **Date Found**| September 20, 2004                                             |
| **Device**    | Dell CPi Notebook, Serial # VLQLW                              |
| **Suspect**   | Greg Schardt (aka "Mr. Evil")                                  |
| **Allegation**| Intercepting Wi-Fi traffic to steal credit cards & credentials |

---

## Objective

Determine whether **Greg Schardt** is a hacker by performing a complete digital forensic investigation on a disk image taken from the abandoned laptop. Answer 31 forensic questions as evidence.

---

## Tools Required

| Tool              | Purpose                                      |
|-------------------|----------------------------------------------|
| `wget`            | Download DD disk image files                 |
| `md5sum`          | Verify image integrity                       |
| `mmls`            | Show disk partitions                         |
| `reglookup` / `regrip` | Parse Windows Registry hives          |
| `evtparse`        | Parse Windows Event Log (.evt files)         |
| `strings`         | Extract printable text from binary files     |
| `grep` / `egrep`  | Search for patterns in files                 |
| `mount` / `losetup` | Mount DD image as filesystem              |
| `file`            | Identify file types                          |
| `rifiuti2`        | Analyze Windows Recycle Bin INFO2            |
| `ClamAV`          | Antivirus scan                               |
| `Wireshark`/`tcpdump` | Analyze .pcap packet capture files     |
| `uniq` / `sort`   | Deduplicate and sort results                 |

---

## Phase 1 — Image Acquisition & Verification

### Step 1: Download DD Image
- Use `wget` (repeated 8 times for all parts) to download the split DD image files.

### Step 2: Merge Image Parts
```bash
cat image.00? > image.dd
```

### Step 3: Verify Integrity
```bash
md5sum image.dd
```

**Q1. What is the image hash? Does the acquisition and verification hash match?**
- Record the MD5 hash and confirm it matches the provided hash.

---

## Phase 2 — Operating System & System Information

### Step 4: Examine Partitions
```bash
mmls image.dd
```

**Q2. What operating system was used on the computer?**
- Look for NTFS partitions; identify Windows version from partition layout.

### Step 5: Extract OS Info from Registry
- Mount the image and extract the `SOFTWARE` registry hive.
- Use `regrip` plugin + `winver` to find OS details.

**Q3. When was the OS install date?**
- Registry key: `InstallDate` → **2004-08-19 22:48:27Z**

### Step 6: Extract Timezone
- Search for `SYSTEM` registry hive.
- Extract timezone settings using `regrip`.

**Q4. What is the timezone setting?**

### Step 7: Registered Owner
- Search `SOFTWARE` hive for `RegisteredOwner`.

**Q5. Who is the registered owner?**

### Step 8: Computer Account Name
- Parse `SYSTEM` hive for `ComputerName`.

**Q6. What is the computer account name?**

---

## Phase 3 — Domain & Network Configuration

### Step 9: Workgroup / Domain
- Dump `SYSTEM` event log.
- Download and run `evtparse` to parse the event log.
- Search for workgroup/domain entries.

**Q7. What is the primary domain (workgroup) name?**

### Step 10: Last Shutdown Time
- Parse `SYSTEM` registry hive for last shutdown time.

**Q8. When was the last recorded computer shutdown date/time?**

---

## Phase 4 — User Account Analysis

### Step 11: SAM Registry Analysis
- Extract `SAM` hive from the image.
- Parse for user accounts, SIDs, login counts, creation dates.

**Q9. How many accounts are recorded (total)?**

**Q10. What is the account name of the user who mostly uses the computer?**

### Step 12: Last Logged-On User
- Method 1: Check shutdown registry key.
- Method 2: Convert epoch timestamp to human-readable date.

**Q11. Who was the last user to logon to the computer?**

---

## Phase 5 — Suspect Identification

### Step 13: Mount the DD Image
```bash
mkdir /mnt/dd_image
losetup /dev/loop0 image.dd
mount /dev/loop0 /mnt/dd_image
```

### Step 14: Search for "Greg Schardt"
```bash
grep -ri "Greg Schardt" /mnt/dd_image/
```
- Focus on `Program Files\look@lan\irunin.ini` (configuration file with owner/username).

### Step 15: Search for "Evil"
```bash
grep -ri "evil" /mnt/dd_image/
```
- Cross-reference Yahoo web visit cache for association between "Evil" and "Greg".

**Q12. What file proves Greg Schardt is Mr. Evil and administrator?**
- Expected: `irunin.ini` from Look@LAN software.

---

## Phase 6 — Network Card & IP/MAC Analysis

### Step 16: List Network Cards
- Parse `SYSTEM` registry for NIC entries.

**Q13. List the network cards used by this computer.**

### Step 17: Find IP and MAC Address
```bash
egrep -rIl "\b([0-9]{1,3}\.){3}[0-9]{1,3}\b" /mnt/dd_image/ > ip_files.txt
egrep -rIl "\b([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b" /mnt/dd_image/ > mac_files.txt
# Find intersection
comm -12 <(sort ip_files.txt) <(sort mac_files.txt)
```
- Verify both in `irunin.ini`.

**Q14. What are the IP address and MAC address of the computer?**

### Step 18: Determine NIC Used During Look@LAN Setup
- Look up MAC OUI prefix at `https://www.adminsub.net/mac-address-finder/`
- Identify manufacturer (XIRCOM).

**Q15. Which NIC card was used during installation and setup of LOOK@LAN?**

---

## Phase 7 — Hacking Software Discovery

### Step 19: List Installed Programs
- Browse `C:\Program Files\` in the mounted image.
- Search registry `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`.

**Q16. List 6 installed programs that may be used for hacking.**

| Program              | Purpose                                      |
|----------------------|----------------------------------------------|
| Ethereal             | Packet sniffer / network traffic capture     |
| Network Stumbler     | Wi-Fi scanner for 802.11a/b/g networks       |
| WinPcap              | Raw packet capture library                   |
| 123 Write All Stored | Password cracker                             |
| Anonymizer Bar 2.0   | Web proxy / identity concealment tool        |
| Cain and Abel        | Password cracker + network sniffer           |
| CuteFTP              | FTP client for file transfer                 |

---

## Phase 8 — Email & News Server Settings

### Step 20: SMTP Email Address
- Locate `NTUSER.DAT` for "Mr. Evil" user profile.
- Use `strings` to extract email pattern:
```bash
strings NTUSER.DAT | grep -Ei "[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}"
```

**Q17. What is the SMTP email address for Mr. Evil?**

### Step 21: NNTP News Server Settings
- Search installed programs for news clients (Forte Agent, Outlook Express).
- Search Outlook Express `.dbx` files for NNTP configuration.
- Find news server: `news.dallas.sbcglobal.net`

**Q18. What are the NNTP (news server) settings for Mr. Evil?**

**Q19. What two installed programs show this information?**

**Q20. List 5 newsgroups that Mr. Evil has subscribed to.**

---

## Phase 9 — IRC Investigation

### Step 22: mIRC Analysis
- Find mIRC installation directory under `Program Files`.
- Search for configuration files (`.ini`, `.log`).

**Q21. What are the mIRC user settings shown when online in a chat channel?**

**Q22. List 3 IRC channels that the user accessed.**

---

## Phase 10 — Packet Capture / Network Interception Evidence

### Step 23: Find Captured Packets
- Navigate to `Documents and Settings\Mr. Evil\My Documents\`.
- Search for `.pcap` files (Ethereal/Wireshark saves).
```bash
find /mnt/dd_image -name "*.pcap"
file <found_file>
```

**Q23. What is the name of the file containing intercepted data?**

### Step 24: Victim Device Identification
- Open `.pcap` in Wireshark.
- Search HTTP headers for `User-Agent` strings.

**Q24. What type of device was the victim using?**

### Step 25: Websites Visited by Victim
```bash
strings <pcap_file> | grep -i "Host:" | sort -u
```

**Q25. What websites was the victim accessing?**

### Step 26: Victim's Web-Based Email Address
```bash
grep -Eio -r -h -I "[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}" /mnt/dd_image/ | sort | uniq -c | sort -rn
```

**Q26. What is the main user's web-based email address?**

### Step 27: Yahoo Mail Web Cache
- Search `Documents and Settings\Mr. Evil\Local Settings\Temporary Internet Files`.

**Q27. Under what file name does Yahoo Mail save cached email copies?**

---

## Phase 11 — Recycle Bin Analysis

### Step 28: Count Executables in Recycle Bin
```bash
find /mnt/dd_image/RECYCLER -name "*.exe"
```

**Q28. How many executable files are in the recycle bin?**

### Step 29: Are the Files Really Deleted?
- No — they can be restored.

**Q29. Are these files really deleted?**

### Step 30: Recover Deleted File Information with Rifiuti2
```bash
apt install rifiuti2
rifiuti /mnt/dd_image/RECYCLER/*/INFO2
```

- Recovers: file deletion time, original path, size, and permanent deletion status.

**Q30. How many files are actually reported deleted by the file system?**
- Expected: **365 deleted files**

---

## Phase 12 — Antivirus Scan

### Step 31: ClamAV Scan
```bash
apt install clamav
freshclam
clamscan -r /mnt/dd_image/
```

**Q31. Perform an Anti-Virus check. Are there any viruses on the computer?**

---

## Deliverables / Questions Summary

| #  | Question                                              | Status |
|----|-------------------------------------------------------|--------|
| 1  | Image hash & verification match?                      | [ ]    |
| 2  | What OS was used?                                     | [ ]    |
| 3  | OS install date?                                      | [ ]    |
| 4  | Timezone setting?                                     | [ ]    |
| 5  | Registered owner?                                     | [ ]    |
| 6  | Computer account name?                                | [ ]    |
| 7  | Primary domain/workgroup name?                        | [ ]    |
| 8  | Last recorded shutdown date/time?                     | [ ]    |
| 9  | Total number of user accounts?                        | [ ]    |
| 10 | Account name of most-used user?                       | [ ]    |
| 11 | Last user to logon?                                   | [ ]    |
| 12 | File that proves Greg = Mr. Evil?                     | [ ]    |
| 13 | Network cards used?                                   | [ ]    |
| 14 | IP address and MAC address?                           | [ ]    |
| 15 | NIC used during LOOK@LAN setup?                       | [ ]    |
| 16 | 6 hacking programs installed?                         | [ ]    |
| 17 | SMTP email address for Mr. Evil?                      | [ ]    |
| 18 | NNTP news server settings?                            | [ ]    |
| 19 | Two programs showing NNTP info?                       | [ ]    |
| 20 | 5 newsgroups subscribed to?                           | [ ]    |
| 21 | mIRC user settings when online?                       | [ ]    |
| 22 | 3 IRC channels accessed?                              | [ ]    |
| 23 | File containing intercepted data?                     | [ ]    |
| 24 | What device was the victim using?                     | [ ]    |
| 25 | Websites visited by victim?                           | [ ]    |
| 26 | Victim's web-based email address?                     | [ ]    |
| 27 | Yahoo mail cached email filename?                     | [ ]    |
| 28 | Number of executables in recycle bin?                 | [ ]    |
| 29 | Are the recycled files really deleted?                | [ ]    |
| 30 | Files reported deleted by the filesystem?             | [ ]    |
| 31 | Any viruses found on the computer?                    | [ ]    |

---

## Conclusion

After completing all 31 forensic questions, compile findings to determine:

- **Is Greg Schardt a hacker?**
- Evidence of hacking tools installed (Ethereal, NetStumbler, Cain & Abel, etc.)
- Evidence of intercepted internet traffic (.pcap files)
- Identity confirmation linking "Greg Schardt" to "Mr. Evil"
- Network activity near public Wi-Fi hotspots (Starbucks, T-Mobile)
- Stolen credentials or credit card data found in captures
