from fastapi import APIRouter, HTTPException
from app.models.investigation import InvestigationRequest, InvestigationResponse
from app.services.nlp_service import NLPService
from app.services.query_builder import DeterministicQueryBuilder
from app.services.mock_siem_service import MockSIEMService

router = APIRouter()
siem_service = MockSIEMService()

@router.post("", response_model=InvestigationResponse)
def investigate(req: InvestigationRequest):
    if not req.query or not req.query.strip():
        raise HTTPException(status_code=400, detail="Query text cannot be empty.")

    try:
        # 1. NLP Intent & Entity extraction with Pydantic validation
        validated_input = NLPService.parse_query(req.query)

        # 2. Deterministic Query Builder
        generated_query = DeterministicQueryBuilder.build_query(validated_input)

        # 3. SIEM Query Execution
        results = siem_service.execute_dsl_query(generated_query)

        # 4. Evidence-Based Threat Analysis & Risk Scoring
        from app.services.threat_engine import ThreatEngine
        threat_analysis = ThreatEngine.analyze_events(results)

        # Clean entities dict (exclude None values)
        entities_dict = {k: v for k, v in validated_input.entities.model_dump().items() if v is not None}

        return InvestigationResponse(
            original_query=req.query,
            intent=validated_input.intent.value,
            entities=entities_dict,
            time_range=validated_input.time_range,
            generated_query=generated_query,
            results=results,
            total_results=len(results),
            threat_analysis=threat_analysis
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Investigation failed: {str(e)}")
