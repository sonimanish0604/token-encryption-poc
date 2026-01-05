from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="Decision Engine")

class DecisionRequest(BaseModel):
    risk_score: int
    credit_score: int
    income: float

class DecisionResponse(BaseModel):
    decision: str
    reason: str


@app.post("/decide", response_model=DecisionResponse)
def decide(req: DecisionRequest) -> DecisionResponse:
    if req.credit_score >= 680 and req.risk_score < 70 and req.income >= 30000:
        return DecisionResponse(decision="APPROVE", reason="Meets policy thresholds")
    return DecisionResponse(decision="DECLINE", reason="Policy thresholds not met")
