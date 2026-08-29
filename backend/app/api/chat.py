from fastapi import APIRouter, HTTPException
from app.models.chat import ChatRequest, ChatResponse
from app.services.session_manager import SessionManager
from app.services.context_resolver import ContextResolver
from app.services.nlp_service import NLPService
from app.services.query_builder import DeterministicQueryBuilder
from app.services.mock_siem_service import MockSIEMService

router = APIRouter()
siem_service = MockSIEMService()

SUGGESTED_ACTIONS = [
    "Show activity",
    "Show timeline",
    "Show affected users",
    "Show related IPs",
    "Show critical events"
]

@router.post("", response_model=ChatResponse)
def chat(req: ChatRequest):
    if not req.message or not req.message.strip():
        raise HTTPException(status_code=400, detail="Message cannot be empty.")

    # 1. Get/Create Session
    session = SessionManager.get_or_create_session(req.conversation_id)

    # Check natural language "Generate report" command
    if "generate" in req.message.lower() and "report" in req.message.lower():
        from app.api.reports import create_report, GenerateReportRequest
        rep_res = create_report(GenerateReportRequest(conversation_id=session.conversation_id))
        report_meta = rep_res.get("report", {})
        down_url = report_meta.get("download_url", "")
        
        return ChatResponse(
            conversation_id=session.conversation_id,
            response=f"✓ Report generated successfully: {report_meta.get('filename')}. You can download or view it below.",
            resolved_intent="generate_report",
            resolved_entities={},
            time_range=session.last_time_range,
            generated_query=session.last_generated_query or {},
            results=session.last_results,
            total_results=len(session.last_results),
            ambiguous=False,
            suggested_actions=SUGGESTED_ACTIONS,
            threat_analysis=getattr(session, "last_threat_analysis", None)
        )

    # 2. Context & Reference Resolution
    augmented_text, context_entities, is_ambiguous, ambiguity_prompt = ContextResolver.resolve_context(req.message, session)

    if is_ambiguous and ambiguity_prompt:
        return ChatResponse(
            conversation_id=session.conversation_id,
            response=ambiguity_prompt,
            resolved_intent="ambiguous_reference",
            resolved_entities={},
            time_range=session.last_time_range,
            generated_query={},
            results=[],
            total_results=0,
            ambiguous=True,
            suggested_actions=SUGGESTED_ACTIONS
        )

    # 3. NLP Intent & Entity extraction
    validated_input = NLPService.parse_query(augmented_text)

    # Merge context entities into validated entities if not overridden
    entities_dict = validated_input.entities.model_dump()
    for k, v in context_entities.items():
        if k != "time_range" and entities_dict.get(k) is None:
            setattr(validated_input.entities, k, v)

    if context_entities.get("time_range") and validated_input.time_range == "24h":
        validated_input.time_range = context_entities["time_range"]

    # 4. Deterministic Query Builder
    generated_query = DeterministicQueryBuilder.build_query(validated_input)

    # 5. SIEM Query Execution
    results = siem_service.execute_dsl_query(generated_query)

    # 6. Update Session State
    session.previous_queries.append(req.message)
    session.last_intent = validated_input.intent.value
    session.last_time_range = validated_input.time_range
    session.last_generated_query = generated_query
    session.last_results = results

    # Track identified entities
    if validated_input.entities.source_ip:
        session.current_target_ip = validated_input.entities.source_ip
        if validated_input.entities.source_ip not in session.identified_ips:
            session.identified_ips.append(validated_input.entities.source_ip)

    if validated_input.entities.username:
        session.current_target_user = validated_input.entities.username
        if validated_input.entities.username not in session.identified_users:
            session.identified_users.append(validated_input.entities.username)

    if validated_input.entities.hostname:
        session.current_target_host = validated_input.entities.hostname
        if validated_input.entities.hostname not in session.identified_hosts:
            session.identified_hosts.append(validated_input.entities.hostname)

    # Extract IPs/Users/Hosts discovered in results
    for r in results:
        src_ip = r.get("source", {}).get("ip")
        if src_ip and src_ip not in session.identified_ips:
            session.identified_ips.append(src_ip)
        usr = r.get("user", {}).get("name")
        if usr and usr not in session.identified_users:
            session.identified_users.append(usr)
        hst = r.get("host", {}).get("name")
        if hst and hst not in session.identified_hosts:
            session.identified_hosts.append(hst)

    SessionManager.update_session(session)

    # Construct response summary
    clean_entities = {k: v for k, v in validated_input.entities.model_dump().items() if v is not None}
    
    from app.services.threat_engine import ThreatEngine
    threat_analysis = ThreatEngine.analyze_events(results)

    if ambiguity_prompt:
        summary_resp = ambiguity_prompt
    elif threat_analysis and threat_analysis.threat_detected:
        summary_resp = f"Analysis complete for intent '{validated_input.intent.value}': {threat_analysis.explanation}"
    elif len(results) > 0:
        summary_resp = f"Found {len(results)} matching event(s) for intent '{validated_input.intent.value}'."
    else:
        summary_resp = f"No events found for intent '{validated_input.intent.value}'."

    return ChatResponse(
        conversation_id=session.conversation_id,
        response=summary_resp,
        resolved_intent=validated_input.intent.value,
        resolved_entities=clean_entities,
        time_range=validated_input.time_range,
        generated_query=generated_query,
        results=results,
        total_results=len(results),
        ambiguous=False,
        suggested_actions=SUGGESTED_ACTIONS,
        threat_analysis=threat_analysis
    )

@router.delete("/{conversation_id}")
def clear_chat(conversation_id: str):
    SessionManager.clear_session(conversation_id)
    return {"status": "cleared", "conversation_id": conversation_id}
