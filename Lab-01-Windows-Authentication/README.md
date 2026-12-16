# Lab 01: Windows Authentication and Network Exposure Investigation

## Overview

This lab investigates Windows authentication events and network exposure using two isolated virtual machines. The exercise combines Windows Event Viewer, PowerShell, Nmap, and SMB client activity to correlate local and remote sign-in attempts with network and firewall evidence.

**Scope:** Authorized testing against personal, isolated lab VMs only. No production systems or third-party networks were tested.

> **Privacy note:** Hostnames, usernames, account details, and other identifying fields have been anonymized. Private lab IP addresses are retained for reproducibility; they are not public-facing addresses. Event excerpts below are selectively summarized rather than raw exports.

## Lab Environment

| Component | Configuration |
| --- | --- |
| Hypervisor | Oracle VirtualBox |
| Analyst VM | Kali Linux |
| Target VM | Windows 11 |
| Network mode | VirtualBox Internal Network |
| Internal network name | `CyberLab` |
| Kali IPv4 | `192.168.56.10/24` |
| Windows IPv4 | `192.168.56.20/24` |
| Gateway / DNS | None on the isolated internal network |

Both VMs were attached to the same internal-only VirtualBox network. The setup separated lab traffic from the host's normal network. NAT access, if required for maintenance or updates, was managed separately and was not used for the remote-authentication tests.

## Objectives

1. Inspect successful and failed Windows authentication events.
2. Query and count security events with PowerShell.
3. Identify externally reachable TCP services with Nmap.
4. Correlate listening ports with Windows processes and services.
5. Observe how a scoped firewall allow rule changes port visibility.
6. Generate controlled failed and successful SMB network authentications.
7. Remove the temporary access rule and confirm the original filtering behavior.

## Investigation

### 1. Validate isolated VM connectivity

Static IPv4 addresses were configured on both VMs. Initial connectivity checks failed because Kali was using a different, cloned MAC address than its VirtualBox adapter's permanent MAC. ARP requests did not receive replies.

The Kali connection profile was configured to use the permanent virtual NIC MAC, then reactivated:

```bash
sudo nmcli connection modify CyberLab 802-3-ethernet.cloned-mac-address permanent
sudo nmcli connection down CyberLab
sudo nmcli connection up CyberLab
```

Connectivity was verified with:

```bash
ping -c 4 192.168.56.20
sudo tcpdump -eni eth0 'arp or icmp'
```

**Result:** ARP request/reply and ICMP echo request/reply traffic were observed. The VMs could communicate across the isolated network.

**Lesson:** Before diagnosing upper-layer services, verify Layer 2 connectivity (MAC/ARP) and Layer 3 addressing (IP/subnet). The MAC mismatch was observed, and restoring the permanent MAC resolved connectivity; the exact VirtualBox filtering mechanism was not independently established.

### 2. Inspect Windows Security events

In Event Viewer, navigate to **Windows Logs → Security** and filter for event IDs `4624` and `4625`.

| Event ID | Logon type | Observed interpretation |
| --- | --- | --- |
| 4625 | 2 | Failed interactive sign-in caused by incorrect password entry |
| 4624 | 2 | Successful interactive sign-in following the failed attempts |
| 4624 | 5 | Normal Windows service logon; not an interactive user sign-in |

The local failed sign-ins had status `0xC000006D` and substatus `0xC000006A` (incorrect password for an existing account). The activity was confirmed to be authorized user error, not an intrusion.

### 3. Query failed sign-ins with PowerShell

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4625
} -MaxEvents 10 | Select-Object TimeCreated, Id, Message

Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4625
} | Measure-Object
```

**Result at this stage:** Two failed logon events were present, matching the known incorrect local password attempts. Additional lab-generated network events were created later.

### 4. Scan exposed TCP services from Kali

Initial scan:

```bash
nmap 192.168.56.20
```

**Result:** All 1,000 default TCP ports were reported as `filtered (no-response)`.

On Windows, list locally listening TCP ports:

```powershell
Get-NetTCPConnection -State Listen |
    Select-Object LocalAddress, LocalPort, OwningProcess |
    Sort-Object LocalPort
```

Observed listening ports included `135`, `139`, `445`, `5040`, `7680`, and several dynamic high ports. Listening locally does not guarantee remote reachability.

Targeted scan:

```bash
nmap -Pn -p 135,139,445,5040,7680 192.168.56.20
```

| TCP port | Scan result |
| --- | --- |
| 135 | Filtered |
| 139 | Filtered |
| 445 | Filtered |
| 5040 | Filtered |
| 7680 | Open |

Identified port 7680 with local Windows service inspection and Nmap version probing:

```powershell
Get-NetTCPConnection -LocalPort 7680 -State Listen |
    Select-Object LocalAddress, LocalPort, OwningProcess

Get-CimInstance Win32_Service |
    Where-Object { $_.Name -eq 'DoSvc' } |
    Select-Object Name, DisplayName, State
```

```bash
nmap -sV -p 7680 192.168.56.20
```

**Result:** Windows identified `DoSvc` (**Delivery Optimization**) as running. Nmap reported port 7680 open but did not confidently identify the software, displaying `pando-pub?` instead. This demonstrates the need to corroborate scanner labels with host-side evidence.

### 5. Inspect Windows Firewall policy

Query rules explicitly matching local port 7680:

```powershell
Get-NetFirewallPortFilter |
    Where-Object { $_.LocalPort -eq '7680' } |
    Get-NetFirewallRule |
    Select-Object DisplayName, Enabled, Direction, Action, Profile
```

**Result:** Enabled inbound Delivery Optimization TCP and UDP allow rules were present, with profile `Any`. Other applicable firewall conditions may also affect the decision.

SMB server support and file-sharing rules were inspected:

```powershell
Get-SmbServerConfiguration | Select-Object EnableSMB2Protocol

Get-NetFirewallRule -DisplayGroup 'File and Printer Sharing' |
    Select-Object DisplayName, Enabled, Direction, Action, Profile
```

**Result:** SMB2/SMB3 support was enabled. The built-in SMB inbound allow rules were disabled. A disabled allow rule is not an explicit block rule; Windows' default inbound behavior can still filter the traffic.

### 6. Temporarily allow SMB from Kali only

A narrowly scoped inbound rule was created on the Windows lab VM:

```powershell
New-NetFirewallRule `
    -DisplayName 'CyberLab - SMB from Kali' `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort 445 `
    -LocalAddress 192.168.56.20 `
    -RemoteAddress 192.168.56.10 `
    -Profile Any
```

Verify from Kali:

```bash
nmap -Pn -p 445 192.168.56.20
```

**Result:** TCP 445 changed from `filtered` to `open`.

The rule allowed traffic to the lab's SMB service only from the specified Kali address. No broad file-sharing rule group was enabled.

### 7. Generate and investigate a failed network authentication

From Kali, attempt an SMB authentication with a deliberately nonexistent account:

```bash
smbclient -L //192.168.56.20 -U 'FakeLabUser'
```

Enter an intentionally incorrect test password when prompted. On Windows, review the resulting **Security Event 4625**.

| Event field | Sanitized observation |
| --- | --- |
| Event ID | `4625` |
| Logon Type | `3` (network) |
| Account Name | `FakeLabUser` |
| Source Network Address | `192.168.56.10` |
| Authentication Package | `NTLM` |
| Status | `0xC000006D` |
| Substatus | `0xC0000064` (unknown account) |

**Result:** The failed SMB authentication was logged with the lab client's IP address and network logon type.

### 8. Correlate a successful network authentication

A separate, authorized SMB login using a valid **lab Windows account** succeeded. Account identifiers are deliberately omitted from this public report.

| Event field | Sanitized observation |
| --- | --- |
| Event ID | `4624` |
| Logon Type | `3` (network) |
| Source Network Address | `192.168.56.10` |
| Logon Process | `NtLmSsp` |
| Authentication Package | `NTLM` |
| NTLM package | `NTLM V2` |
| Result | Successful authentication |

**Finding:** The same client IP appeared in both a failed network logon and a later successful network logon. In a real investigation, this sequence would warrant checking authorization, timing, account usage, and other events. In this lab both actions were deliberately performed by the operator. Successful SMB authentication does not, by itself, establish administrative access or system compromise.

### 9. Remove the test rule and verify cleanup

On Windows:

```powershell
Remove-NetFirewallRule -DisplayName 'CyberLab - SMB from Kali'
```

Then on Kali:

```bash
nmap -Pn -p 445 192.168.56.20
```

**Confirmed result:** TCP 445 returned to `filtered` after removal of the temporary firewall rule.

## Key Findings

- An incorrect local password produced a failed **interactive** logon (`4625`, Type `2`).
- An SMB authentication attempt from Kali produced a failed **network** logon (`4625`, Type `3`) with the source IP recorded.
- A valid lab-account SMB login produced a successful **network** logon (`4624`, Type `3`).
- Host-side listening ports and externally reachable ports are not equivalent.
- Windows Delivery Optimization was identified behind open TCP port 7680, while Nmap's service label was inconclusive.
- A scoped firewall allow rule changed SMB TCP 445 from `filtered` to `open`; removing it restored filtering.
- Event IDs, logon types, status/substatus codes, and source IPs help distinguish normal activity from potentially suspicious authentication patterns.

## Security Takeaways

- Correlate authentication events with source IPs, account names, logon types, and surrounding activity before drawing conclusions.
- Do not equate an Nmap service label with confirmed software identification.
- Follow least privilege by allowing only necessary sources, ports, and protocols.
- An explicit Windows Firewall block generally takes precedence over a matching ordinary allow rule; a disabled rule is ignored.
- Remove temporary access rules when an investigation or test is complete.

## Limitations

- This was a controlled two-VM exercise, not a production incident.
- Authentication examples were generated intentionally and did not represent unauthorized activity.
- No vulnerability exploitation, password guessing campaign, or privilege escalation was performed.
- Only selected ports and services were investigated. A full security assessment would require broader authorized testing.

## Tools Used

`VirtualBox` · `Windows Event Viewer` · `PowerShell` · `Kali Linux` · `Nmap` · `smbclient` · `tcpdump` · `nmcli`

---

**Lab status:** Technical exercises completed; temporary SMB firewall rule removed and filtering verified.
