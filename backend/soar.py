"""soar.py: Security Orchestration, Automation, and Response (SOAR) engine.
Provides active containment, quarantine lease tracking, multi-platform defensive rule generation,
and automated response playbooks.
"""
import copy
import datetime as dt
import threading
from typing import Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from backend.auth import get_current_user, require_role

router = APIRouter(prefix="/api/soar", tags=["soar"])


class QuarantineEntry(BaseModel):
    id: int
    target_ip: str
    reason: str
    severity: str = "High"
    incident_id: Optional[int] = None
    action: str = "BLOCK"
    enacted_by: str = "analyst"
    enacted_at: str
    duration_s: int  # 0 = permanent
    expires_at: Optional[str] = None
    remaining_s: int = 0
    status: str = "ACTIVE"  # ACTIVE, RELEASED, EXPIRED
    intercepted_flows: int = 0


class BlockRequest(BaseModel):
    ip: str = Field(..., description="IPv4 or IPv6 address to quarantine")
    reason: str = Field("Manual SOC Analyst containment", description="Threat justification")
    duration_s: int = Field(900, description="Quarantine lease duration in seconds (0 = permanent)")
    severity: str = Field("High", description="Incident severity: Critical, High, Medium, Info")
    incident_id: Optional[int] = None
    action: str = Field("BLOCK", description="Action type: BLOCK, RATE_LIMIT, MONITOR")


class ReleaseRequest(BaseModel):
    ip: Optional[str] = None
    entry_id: Optional[int] = None
    reason: str = Field("Manual release by SOC operator", description="Reason for unblocking")


class PlaybookExecuteRequest(BaseModel):
    playbook_id: str
    target_ip: str
    severity: str = "High"
    family: Optional[str] = None
    port: Optional[int] = None
    incident_id: Optional[int] = None


class SOAREngine:
    """Thread-safe SOAR state manager for IP quarantines, active defenses, and playbooks."""

    def __init__(self):
        self._lock = threading.Lock()
        self._next_id = 1
        # target_ip -> entry dict
        self._quarantines: Dict[str, dict] = {}
        # Historical / released list
        self._history: List[dict] = []
        self._total_intercepted = 0

    def audit_leases(self):
        """Audits active quarantines and marks expired leases."""
        now = dt.datetime.now(dt.timezone.utc)
        with self._lock:
            for ip, q in list(self._quarantines.items()):
                if q["status"] == "ACTIVE" and q["duration_s"] > 0:
                    exp = dt.datetime.fromisoformat(q["expires_at"])
                    if now >= exp:
                        q["status"] = "EXPIRED"
                        q["remaining_s"] = 0
                        self._history.append(copy.deepcopy(q))
                        del self._quarantines[ip]

    def is_blocked(self, ip: str) -> bool:
        """Returns True if the IP is actively quarantined."""
        self.audit_leases()
        with self._lock:
            q = self._quarantines.get(ip)
            if q and q["status"] == "ACTIVE":
                q["intercepted_flows"] += 1
                self._total_intercepted += 1
                return True
            return False

    def block_ip(self, ip: str, reason: str, duration_s: int = 900,
                 severity: str = "High", user: str = "analyst",
                 incident_id: Optional[int] = None, action: str = "BLOCK") -> dict:
        """Enacts an active quarantine lease on target IP."""
        now = dt.datetime.now(dt.timezone.utc)
        expires_at = (now + dt.timedelta(seconds=duration_s)).isoformat() if duration_s > 0 else None

        with self._lock:
            entry_id = self._next_id
            self._next_id += 1

            entry = {
                "id": entry_id,
                "target_ip": ip.strip(),
                "reason": reason.strip(),
                "severity": severity,
                "incident_id": incident_id,
                "action": action,
                "enacted_by": user,
                "enacted_at": now.isoformat(),
                "duration_s": duration_s,
                "expires_at": expires_at,
                "remaining_s": duration_s,
                "status": "ACTIVE",
                "intercepted_flows": 0,
            }
            self._quarantines[ip.strip()] = entry
            return copy.deepcopy(entry)

    def release_ip(self, ip: Optional[str] = None, entry_id: Optional[int] = None,
                   user: str = "analyst", reason: str = "") -> bool:
        """Releases an active quarantine lease."""
        with self._lock:
            target_key = None
            if ip and ip in self._quarantines:
                target_key = ip
            elif entry_id:
                for k, v in self._quarantines.items():
                    if v["id"] == entry_id:
                        target_key = k
                        break

            if target_key:
                q = self._quarantines[target_key]
                q["status"] = "RELEASED"
                q["released_by"] = user
                q["released_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
                q["release_reason"] = reason
                self._history.append(copy.deepcopy(q))
                del self._quarantines[target_key]
                return True
            return False

    def get_quarantines(self, include_history: bool = False) -> List[dict]:
        """Returns list of active (and optionally expired/released) quarantines with live countdowns."""
        now = dt.datetime.now(dt.timezone.utc)
        with self._lock:
            results = []
            for ip, q in list(self._quarantines.items()):
                item = copy.deepcopy(q)
                if item["duration_s"] > 0 and item["expires_at"]:
                    exp = dt.datetime.fromisoformat(item["expires_at"])
                    rem = int((exp - now).total_seconds())
                    if rem <= 0:
                        item["status"] = "EXPIRED"
                        item["remaining_s"] = 0
                        self._history.append(copy.deepcopy(item))
                        del self._quarantines[ip]
                        if include_history:
                            results.append(item)
                        continue
                    item["remaining_s"] = rem
                else:
                    item["remaining_s"] = -1  # Permanent
                results.append(item)

            if include_history:
                results.extend(copy.deepcopy(self._history[-50:]))

            # Sort active first, then by enacted_at descending
            results.sort(key=lambda x: (x["status"] != "ACTIVE", x.get("enacted_at", "")), reverse=False)
            return results

    def get_stats(self) -> dict:
        """Returns overview statistics of active defense actions."""
        with self._lock:
            active_count = len([q for q in self._quarantines.values() if q["status"] == "ACTIVE"])
            return {
                "active_quarantines": active_count,
                "historical_mitigations": len(self._history),
                "total_intercepted_flows": self._total_intercepted,
            }


# Singleton SOAR Engine
soar_engine = SOAREngine()
soar_ctx = {}  # Filled in by server.py (notify_ws, etc.)


# ===================== DEFENSIVE RULE GENERATOR =====================
def generate_firewall_rules(ip: str, port: Optional[int] = None, proto: str = "tcp",
                            severity: str = "High", reason: str = "PIDS Intrusion Containment") -> dict:
    """Generates production-grade, syntactically-valid mitigation commands across top platforms."""
    clean_ip = ip.strip()
    safe_proto = proto.lower() if proto in ("tcp", "udp", "icmp") else "tcp"
    port_spec = f" --dport {int(port)}" if port and 0 < int(port) <= 65535 else ""
    comment = f"PIDS-SOAR-{severity.upper()}"

    # Linux iptables
    iptables_cmd = f"sudo iptables -I INPUT 1 -p {safe_proto} -s {clean_ip}{port_spec} -j DROP -m comment --comment \"{comment}\""
    iptables_flush = f"sudo iptables -D INPUT -p {safe_proto} -s {clean_ip}{port_spec} -j DROP -m comment --comment \"{comment}\""

    # Linux nftables
    nftables_cmd = (
        f"sudo nft add table inet pids_filter\n"
        f"sudo nft add chain inet pids_filter input '{{ type filter hook input priority -10; policy accept; }}'\n"
        f"sudo nft insert rule inet pids_filter input ip saddr {clean_ip} drop"
    )

    # Windows Defender Firewall (PowerShell)
    ps_rule_name = f"PIDS_SOAR_BLOCK_{clean_ip}"
    win_fw_cmd = (
        f'New-NetFirewallRule -DisplayName "{ps_rule_name}" '
        f'-Direction Inbound -Action Block -RemoteAddress {clean_ip} '
        f'-Description "PIDS SOAR Quarantine: {reason}" -Profile Any'
    )
    win_fw_remove = f'Remove-NetFirewallRule -DisplayName "{ps_rule_name}"'

    # Suricata / Snort 3 Rule
    snort_sid = 9900000 + (abs(hash(clean_ip)) % 90000)
    suricata_rule = (
        f'drop {safe_proto} {clean_ip} any -> $HOME_NET any '
        f'(msg:"PIDS SOAR: Dropping traffic from quarantined hostile IP {clean_ip}"; '
        f'reference:url,github.com/alankurian1015-sudo/Predictive-IDS; '
        f'sid:{snort_sid}; rev:1;)'
    )

    # Cisco IOS / ASA Access List
    cisco_cmd = (
        f"ip access-list extended PIDS_QUARANTINE_IN\n"
        f" deny ip host {clean_ip} any log\n"
        f" permit ip any any"
    )

    # Cloudflare WAF Access Rule (cURL)
    cf_curl = (
        f'curl -X POST "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/firewall/access_rules/rules" \\\n'
        f'  -H "Authorization: Bearer $CF_API_TOKEN" \\\n'
        f'  -H "Content-Type: application/json" \\\n'
        f'  --data \'{{"mode":"block","configuration":{{"target":"ip","value":"{clean_ip}"}},"notes":"{reason}"}}\''
    )

    # AWS Network ACL Entry (AWS CLI)
    aws_cli = (
        f'aws ec2 create-network-acl-entry \\\n'
        f'  --network-acl-id $NACL_ID \\\n'
        f'  --rule-number 100 \\\n'
        f'  --protocol -1 \\\n'
        f'  --rule-action deny \\\n'
        f'  --cidr-block "{clean_ip}/32" \\\n'
        f'  --ingress'
    )

    return {
        "target_ip": clean_ip,
        "severity": severity,
        "reason": reason,
        "rules": {
            "iptables": {
                "name": "Linux iptables",
                "syntax": "bash",
                "apply": iptables_cmd,
                "rollback": iptables_flush,
                "description": "Inserts priority DROP rule into the Linux kernel netfilter input chain."
            },
            "nftables": {
                "name": "Linux nftables",
                "syntax": "bash",
                "apply": nftables_cmd,
                "rollback": f"sudo nft delete rule inet pids_filter input ip saddr {clean_ip} drop",
                "description": "Modern high-throughput Linux packet classification framework rule."
            },
            "windows_firewall": {
                "name": "Windows Defender Firewall",
                "syntax": "powershell",
                "apply": win_fw_cmd,
                "rollback": win_fw_remove,
                "description": "Registers an Inbound Block security policy across all Windows network profiles."
            },
            "suricata_snort": {
                "name": "Suricata / Snort 3 Signature",
                "syntax": "plaintext",
                "apply": suricata_rule,
                "rollback": "# Remove rule with sid:" + str(snort_sid),
                "description": "NIDS drop signature for inline edge sensor enforcement."
            },
            "cisco_ios": {
                "name": "Cisco IOS / ASA ACL",
                "syntax": "cisco",
                "apply": cisco_cmd,
                "rollback": f"no access-list PIDS_QUARANTINE_IN deny ip host {clean_ip} any",
                "description": "Enterprise border router / core switch packet filtering ACL."
            },
            "cloudflare_waf": {
                "name": "Cloudflare WAF API",
                "syntax": "bash",
                "apply": cf_curl,
                "rollback": "# Call DELETE /firewall/access_rules/rules/{rule_id}",
                "description": "Edge CDN / reverse proxy global IP denial entry."
            },
            "aws_nacl": {
                "name": "AWS VPC Network ACL",
                "syntax": "bash",
                "apply": aws_cli,
                "rollback": f"aws ec2 delete-network-acl-entry --network-acl-id $NACL_ID --rule-number 100 --ingress",
                "description": "Stateless cloud subnet firewall deny rule."
            }
        }
    }


# ===================== PREDEFINED SOAR PLAYBOOKS =====================
PLAYBOOKS = [
    {
        "id": "PB-01",
        "name": "SSH & Credential Brute-Force Automated Quarantine",
        "category": "Credential Access",
        "trigger_condition": "Brute force attack signature or SSH/FTP port targeting",
        "default_duration_s": 1800,  # 30 mins
        "action": "BLOCK",
        "description": "Quarantines hostile origin IP, generates Linux iptables & Windows firewall rules, logs auth tamper record.",
        "steps": [
            "Enact temporary 30-minute quarantine lease on source IP",
            "Generate drop rules on Ports 22 & 21",
            "Notify SOC analyst queue and flag for credential rotation"
        ]
    },
    {
        "id": "PB-02",
        "name": "Volumetric DoS & Flood Scrubbing",
        "category": "Denial of Service",
        "trigger_condition": "DoS/DDoS attack family or extreme packet burst velocity",
        "default_duration_s": 3600,  # 1 hour
        "action": "BLOCK",
        "description": "Edge rate-limiting, SYN cookie enforcement recommendation, and 1-hour source subnet containment.",
        "steps": [
            "Enact 1-hour edge drop lease on attacker IP",
            "Generate edge BGP Blackholing / Cloudflare WAF drop payload",
            "Trigger automated server replica health verification"
        ]
    },
    {
        "id": "PB-03",
        "name": "Web Exploitation & SQLi Shield",
        "category": "Web Application",
        "trigger_condition": "Web attack family (SQLi, XSS, Command Injection)",
        "default_duration_s": 7200,  # 2 hours
        "action": "BLOCK",
        "description": "Isolates IP at WAF perimeter, sanitizes application session cache, generates Suricata drop signature.",
        "steps": [
            "Quarantine adversary IP across application ingress reverse proxies",
            "Generate Cloudflare / AWS WAF custom drop rule",
            "Invalidate any active HTTP session tokens associated with origin IP"
        ]
    },
    {
        "id": "PB-04",
        "name": "Botnet Command & Control (C2) Neutralization",
        "category": "Lateral Movement & C2",
        "trigger_condition": "Botnet communication or persistent C2 beaconing pattern",
        "default_duration_s": 0,  # Permanent
        "action": "BLOCK",
        "description": "Permanent host quarantine, immediate network socket termination, and internal DNS sinkholing.",
        "steps": [
            "Apply zero-tolerance permanent quarantine lease on origin IP",
            "Generate immediate local firewall block and Cisco core ACL",
            "Recommend local host isolation and forensic memory dump"
        ]
    },
    {
        "id": "PB-05",
        "name": "Reconnaissance & Port-Scan Dynamic Tarpit",
        "category": "Reconnaissance",
        "trigger_condition": "PortScan or network sweep across multiple ports",
        "default_duration_s": 600,  # 10 mins
        "action": "RATE_LIMIT",
        "description": "Applies a 10-minute temporary containment to degrade adversary scanner velocity without false-positive penalty.",
        "steps": [
            "Place scanning host on temporary 10-minute observation cooldown",
            "Rate-limit incoming TCP SYN packets from source IP",
            "Preemptively alert downstream critical servers"
        ]
    }
]


# ===================== API ENDPOINTS =====================
@router.get("/quarantine")
def list_quarantines(all: bool = False, user: dict = Depends(get_current_user)):
    """Returns all active (and optionally expired/released) quarantine leases."""
    soar_engine.audit_leases()
    leases = soar_engine.get_quarantines(include_history=all)
    stats = soar_engine.get_stats()
    return {"ok": True, "quarantines": leases, "stats": stats}


@router.post("/block")
def block_ip(req: BlockRequest, operator: dict = Depends(require_role(["admin", "analyst"]))):
    """Enforces active quarantine lease on target IP."""
    if not req.ip or "." not in req.ip and ":" not in req.ip:
        raise HTTPException(status_code=400, detail="Invalid IP address format.")

    entry = soar_engine.block_ip(
        ip=req.ip,
        reason=req.reason,
        duration_s=req.duration_s,
        severity=req.severity,
        user=operator.get("username", "analyst"),
        incident_id=req.incident_id,
        action=req.action
    )

    notify = soar_ctx.get("notify_ws")
    if notify:
        notify()

    return {"ok": True, "quarantine": entry}


@router.post("/release")
def release_ip(req: ReleaseRequest, operator: dict = Depends(require_role(["admin", "analyst"]))):
    """Releases an active quarantine lease."""
    if not req.ip and not req.entry_id:
        raise HTTPException(status_code=400, detail="Must supply either 'ip' or 'entry_id'.")

    ok = soar_engine.release_ip(
        ip=req.ip,
        entry_id=req.entry_id,
        user=operator.get("username", "analyst"),
        reason=req.reason
    )

    notify = soar_ctx.get("notify_ws")
    if notify:
        notify()

    return {"ok": ok, "released": ok}


@router.get("/rules/{ip}")
def get_firewall_rules(ip: str, port: Optional[int] = None, proto: str = "tcp",
                       severity: str = "High", user: dict = Depends(get_current_user)):
    """Returns multi-platform defensive firewall rules for the specified IP."""
    return generate_firewall_rules(ip, port=port, proto=proto, severity=severity)


@router.get("/playbooks")
def list_playbooks(user: dict = Depends(get_current_user)):
    """Returns all available predefined SOAR mitigation playbooks."""
    return {"ok": True, "playbooks": PLAYBOOKS}


@router.post("/playbook/execute")
def execute_playbook(req: PlaybookExecuteRequest, operator: dict = Depends(require_role(["admin", "analyst"]))):
    """Executes a SOAR playbook against a target IP."""
    pb = next((p for p in PLAYBOOKS if p["id"] == req.playbook_id), None)
    if not pb:
        raise HTTPException(status_code=404, detail=f"Playbook {req.playbook_id} not found.")

    # Quarantine the target IP according to playbook spec
    entry = soar_engine.block_ip(
        ip=req.target_ip,
        reason=f"Executed SOAR Playbook {pb['id']} ({pb['name']})",
        duration_s=pb["default_duration_s"],
        severity=req.severity or "High",
        user=operator.get("username", "analyst"),
        incident_id=req.incident_id,
        action=pb["action"]
    )

    # Generate firewall rules
    rules = generate_firewall_rules(
        ip=req.target_ip,
        port=req.port,
        severity=req.severity or "High",
        reason=pb["name"]
    )

    notify = soar_ctx.get("notify_ws")
    if notify:
        notify()

    return {
        "ok": True,
        "playbook": pb,
        "quarantine": entry,
        "rules": rules,
        "executed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "operator": operator.get("username", "analyst")
    }
