import re
from typing import Tuple, Dict, Any
from app.models.investigation import IntentEnum, EntitiesModel, ValidatedInvestigationInput

class NLPService:
    @staticmethod
    def parse_query(text: str) -> ValidatedInvestigationInput:
        lower_text = text.lower()

        # 1. Extract Time Range
        time_range = "24h"
        if "last hour" in lower_text or "1 hour" in lower_text:
            time_range = "1h"
        elif "last 2 hours" in lower_text or "2 hours" in lower_text:
            time_range = "2h"
        elif "last 24 hours" in lower_text or "24 hours" in lower_text:
            time_range = "24h"
        elif "today" in lower_text:
            time_range = "today"
        elif "yesterday" in lower_text:
            time_range = "yesterday"
        elif "last 7 days" in lower_text or "7 days" in lower_text or "last week" in lower_text:
            time_range = "7d"

        # 2. Extract Entities
        entities_dict: Dict[str, Any] = {}

        # IP extraction
        ip_matches = re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", text)
        if ip_matches:
            entities_dict["source_ip"] = ip_matches[0]
            if len(ip_matches) > 1:
                entities_dict["destination_ip"] = ip_matches[1]

        # Protocol
        for proto in ["ssh", "https", "http", "dns", "rdp"]:
            if proto in lower_text:
                entities_dict["protocol"] = proto
                break

        # Severity
        for sev in ["critical", "high", "medium", "low", "info"]:
            if sev in lower_text:
                entities_dict["severity"] = sev
                break

        # Username extraction (e.g., user admin, username root, user jdoe)
        user_match = re.search(r"\b(?:user|username|account)\s+([a-zA-Z0-9_\-\.]+)\b", lower_text)
        if user_match:
            entities_dict["username"] = user_match.group(1)

        # Hostname extraction (e.g., host server-01, workstation wkst-104)
        host_match = re.search(r"\b(?:host|hostname|workstation|server)\s+([a-zA-Z0-9_\-\.]+)\b", lower_text)
        if host_match:
            entities_dict["hostname"] = host_match.group(1)

        # Port extraction (e.g., port 22, port 443)
        port_match = re.search(r"\bport\s+([0-9]{1,5})\b", lower_text)
        if port_match:
            try:
                entities_dict["port"] = int(port_match.group(1))
            except ValueError:
                pass

        # Country
        for c in ["russia", "china", "india", "brazil", "north korea"]:
            if c in lower_text:
                entities_dict["country"] = c.title()
                break

        # 3. Detect Intent
        intent = IntentEnum.GENERAL_SEARCH
        if "failed" in lower_text or "failure" in lower_text or "unsuccessful" in lower_text:
            intent = IntentEnum.AUTHENTICATION_FAILURE
        elif "successful login" in lower_text or "login success" in lower_text or "auth success" in lower_text:
            intent = IntentEnum.AUTHENTICATION_SUCCESS
        elif "brute" in lower_text or "brute force" in lower_text or "password spray" in lower_text:
            intent = IntentEnum.BRUTE_FORCE
        elif "malware" in lower_text or "powershell" in lower_text or "trojan" in lower_text or "ransomware" in lower_text:
            intent = IntentEnum.MALWARE_ALERT
        elif "anomaly" in lower_text or "exfiltration" in lower_text or "suspicious network" in lower_text:
            intent = IntentEnum.NETWORK_ANOMALY
        elif "source_ip" in entities_dict or "destination_ip" in entities_dict or "from ip" in lower_text or "ip " in lower_text:
            if intent == IntentEnum.GENERAL_SEARCH:
                intent = IntentEnum.IP_INVESTIGATION
        elif "username" in entities_dict or "user" in lower_text:
            if intent == IntentEnum.GENERAL_SEARCH:
                intent = IntentEnum.USER_INVESTIGATION
        elif "hostname" in entities_dict or "host" in lower_text:
            if intent == IntentEnum.GENERAL_SEARCH:
                intent = IntentEnum.HOST_INVESTIGATION

        # Validate with Pydantic EntitiesModel
        validated_entities = EntitiesModel(**entities_dict)

        return ValidatedInvestigationInput(
            intent=intent,
            entities=validated_entities,
            time_range=time_range
        )
