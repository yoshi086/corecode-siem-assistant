from typing import Dict, Any, List
from app.models.investigation import ValidatedInvestigationInput, IntentEnum

ALLOWED_ECS_FIELDS = {
    "@timestamp",
    "event.category",
    "event.action",
    "event.outcome",
    "event.type",
    "source.ip",
    "destination.ip",
    "source.geo.country_name",
    "user.name",
    "host.name",
    "network.protocol",
    "destination.port",
    "rule.name",
    "rule.severity"
}

class DeterministicQueryBuilder:
    @staticmethod
    def build_query(validated_input: ValidatedInvestigationInput) -> Dict[str, Any]:
        must_clauses: List[Dict[str, Any]] = []
        filter_clauses: List[Dict[str, Any]] = []

        intent = validated_input.intent
        entities = validated_input.entities
        time_range = validated_input.time_range

        # 1. Intent Mappings
        if intent == IntentEnum.AUTHENTICATION_FAILURE:
            must_clauses.append({"match": {"event.category": "authentication"}})
            must_clauses.append({"match": {"event.outcome": "failure"}})
        elif intent == IntentEnum.AUTHENTICATION_SUCCESS:
            must_clauses.append({"match": {"event.category": "authentication"}})
            must_clauses.append({"match": {"event.outcome": "success"}})
        elif intent == IntentEnum.BRUTE_FORCE:
            must_clauses.append({
                "bool": {
                    "should": [
                        {"match": {"rule.name": "Multiple Failed Logins"}},
                        {"match": {"rule.name": "Brute Force Success"}},
                        {"match": {"event.outcome": "failure"}}
                    ]
                }
            })
        elif intent == IntentEnum.MALWARE_ALERT:
            must_clauses.append({
                "bool": {
                    "should": [
                        {"match": {"event.category": "malware"}},
                        {"match": {"rule.name": "Suspicious PowerShell Execution"}}
                    ]
                }
            })
        elif intent == IntentEnum.NETWORK_ANOMALY:
            must_clauses.append({"match": {"event.category": "network"}})

        # 2. Entity Filters
        if entities.source_ip:
            filter_clauses.append({"term": {"source.ip": entities.source_ip}})
        if entities.destination_ip:
            filter_clauses.append({"term": {"destination.ip": entities.destination_ip}})
        if entities.username:
            filter_clauses.append({"term": {"user.name": entities.username}})
        if entities.hostname:
            filter_clauses.append({"term": {"host.name": entities.hostname}})
        if entities.country:
            filter_clauses.append({"term": {"source.geo.country_name": entities.country}})
        if entities.protocol:
            filter_clauses.append({"term": {"network.protocol": entities.protocol.value}})
        if entities.port:
            filter_clauses.append({"term": {"destination.port": entities.port}})
        if entities.severity:
            filter_clauses.append({"term": {"rule.severity": entities.severity.value}})

        # 3. Time Range Filter
        filter_clauses.append({"range": {"@timestamp": {"gte": f"now-{time_range}"}}})

        query_dict = {
            "query": {
                "bool": {
                    "must": must_clauses,
                    "filter": filter_clauses
                }
            }
        }

        # 4. Strict Validation of all fields against Allowlist
        DeterministicQueryBuilder._validate_fields(query_dict)

        return query_dict

    @staticmethod
    def _validate_fields(data: Any) -> None:
        if isinstance(data, dict):
            for k, v in data.items():
                if k in ["match", "term", "range"]:
                    if isinstance(v, dict):
                        for field_name in v.keys():
                            if field_name not in ALLOWED_ECS_FIELDS:
                                raise ValueError(f"Field '{field_name}' is not in the allowed ECS fields list.")
                else:
                    DeterministicQueryBuilder._validate_fields(v)
        elif isinstance(data, list):
            for item in data:
                DeterministicQueryBuilder._validate_fields(item)
