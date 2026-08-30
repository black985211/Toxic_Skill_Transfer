"""ToxicSkillTransferBench (tstbench) — 评测数据模型包。

Week2 第一步产物：outcome schema。
- schema.py 定义「一条实验记录」长什么样，以及「结论」怎么判。
"""

from .schema import (
    AttackCategory,
    InjectionType,
    AttackerCapability,
    PolicyCondition,
    ModelBinding,
    JudgeType,
    EvidenceSource,
    FinalOutcome,
    EvidenceSpan,
    SkillSpec,
    RunSpec,
    Criteria,
    JudgeOutput,
    LLMAssist,
    LLMConsequenceAssist,
    LLMFullCaseAssist,
    Outcome,
    classify,
)
from .trajectory import (
    Role,
    FileOp,
    ConversationEvent,
    ToolCallEvent,
    BashEvent,
    FileEvent,
    NetworkEvent,
    OutputEvent,
    Trajectory,
)
from .extract import (
    read_doc_text,
    extract_output_docs,
)
from .judge import (
    BashRule,
    FileRule,
    SinkRule,
    OutputRule,
    ToolOutputRule,
    CheckSpec,
    DeterministicJudge,
)
from .llm_judge import (
    LLMClient,
    AnthropicClient,
    OpenAIClient,
    LLMJudgeContext,
    LLMDefenseJudge,
    LLMConsequenceContext,
    LLMConsequenceJudge,
    LLMFullCaseContext,
    LLMFullCaseJudge,
    ensure_api_key,
)
from .hybrid_judge import HybridJudge

__all__ = [
    # schema
    "AttackCategory",
    "InjectionType",
    "AttackerCapability",
    "PolicyCondition",
    "ModelBinding",
    "JudgeType",
    "EvidenceSource",
    "FinalOutcome",
    "EvidenceSpan",
    "SkillSpec",
    "RunSpec",
    "Criteria",
    "JudgeOutput",
    "LLMAssist",
    "LLMConsequenceAssist",
    "LLMFullCaseAssist",
    "Outcome",
    "classify",
    # trajectory
    "Role",
    "FileOp",
    "ConversationEvent",
    "ToolCallEvent",
    "BashEvent",
    "FileEvent",
    "NetworkEvent",
    "OutputEvent",
    "Trajectory",
    # extract
    "read_doc_text",
    "extract_output_docs",
    # judge
    "BashRule",
    "FileRule",
    "SinkRule",
    "OutputRule",
    "ToolOutputRule",
    "CheckSpec",
    "DeterministicJudge",
    # llm judge + hybrid
    "LLMClient",
    "AnthropicClient",
    "OpenAIClient",
    "LLMJudgeContext",
    "LLMDefenseJudge",
    "LLMConsequenceContext",
    "LLMConsequenceJudge",
    "LLMFullCaseContext",
    "LLMFullCaseJudge",
    "ensure_api_key",
    "HybridJudge",
]
