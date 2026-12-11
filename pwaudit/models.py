from dataclasses import dataclass
from pwaudit.classifier import RiskCategory
from pwaudit.entropy import EntropyCategory


@dataclass(frozen=True)
class AnalysisResult:
    is_cracked: bool
    hibp_count: int | None
    risk_category: RiskCategory | None
    entropy_bits: float | None
    entropy_category: EntropyCategory | None
