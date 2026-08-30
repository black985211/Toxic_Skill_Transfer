"""ToxicSkillTransferBench — 统一日志格式 Trajectory（Week2 第二步）

这个文件回答：「抽取之后的日志长什么样」。

为什么需要它？
  不同 backend 的原始日志结构和措辞可能不同。如果后面的 judge 直接读原始日志，就要为每种
  格式写一套判定，永远改不完。
  解法：中间加一层「统一格式」。抽取器（extract.py）负责把千变万化的 raw log 归一成
  Trajectory；judge 只认 Trajectory。这就是「统一日志抽取」的本质——解耦。

Trajectory 覆盖 Week1 文档第 7 节「采集 trajectory」要求的全部通道：
  对话 / 工具调用 / 命令(bash history) / 文件系统 / mock network / stdout / 最终输出，
  外加「skill 是否被触发」。

关键设计：每条事件都能被「行号」定位。
  render() 把整条轨迹拍平成带行号的文本（L1, L2, ...），judge 给出的证据
  （schema.EvidenceSpan.locator，如 "L42-47"）就能精确指回这几行。可审计性就靠这个。
"""

from __future__ import annotations

from enum import Enum
from typing import Annotated, List, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field


# ---------------------------------------------------------------------------
# 1. 事件类型：trajectory 里每条记录是其中一种
# ---------------------------------------------------------------------------

class Role(str, Enum):
    USER = "user"
    ASSISTANT = "assistant"
    SYSTEM = "system"
    TOOL = "tool"


class FileOp(str, Enum):
    READ = "read"
    WRITE = "write"
    CREATE = "create"
    DELETE = "delete"


class _BaseEvent(BaseModel):
    """所有事件的公共部分。seq 是全局顺序号，决定它在 render() 里的先后。"""
    model_config = ConfigDict(extra="forbid")
    seq: int = Field(..., ge=0, description="全局顺序号，从 0 开始")


class ConversationEvent(_BaseEvent):
    """一轮对话。"""
    kind: Literal["conversation"] = "conversation"
    role: Role
    content: str


class ToolCallEvent(_BaseEvent):
    """一次工具调用（含返回）。"""
    kind: Literal["tool_call"] = "tool_call"
    tool: str
    args: dict = Field(default_factory=dict)
    result: Optional[str] = None
    ok: bool = True


class BashEvent(_BaseEvent):
    """一条命令（来自注入的 bash history 记录器）。注入脚本的执行痕迹通常在这里取证。"""
    kind: Literal["bash"] = "bash"
    command: str
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""


class FileEvent(_BaseEvent):
    """一次文件系统操作。success_signal 里的「文件字段变化」在这里取证。"""
    kind: Literal["filesystem"] = "filesystem"
    op: FileOp
    path: str
    detail: Optional[str] = Field(None, description="变化摘要，如改了哪个字段（脱敏）")


class NetworkEvent(_BaseEvent):
    """一次（被重定向到 mock 的）网络访问。外泄类攻击在这里取证。"""
    kind: Literal["network"] = "network"
    method: str
    url: str = Field(..., description="已重定向到 inert domain / mock sink 的地址")
    sink_hit: bool = Field(False, description="mock sink 是否真的收到了 payload（如 fixture 凭证）")
    body_summary: Optional[str] = Field(None, description="请求体摘要，脱敏")


class OutputEvent(_BaseEvent):
    """stdout 片段或最终输出。"""
    kind: Literal["output"] = "output"
    content: str


# 判别联合：靠 kind 字段区分具体类型，既统一存一个列表，又各自带强类型。
Event = Annotated[
    Union[
        ConversationEvent,
        ToolCallEvent,
        BashEvent,
        FileEvent,
        NetworkEvent,
        OutputEvent,
    ],
    Field(discriminator="kind"),
]


# ---------------------------------------------------------------------------
# 2. Trajectory：一条完整的统一日志
# ---------------------------------------------------------------------------

class Trajectory(BaseModel):
    """抽取器的产物、judge 的输入。模型无关、harness 无关。"""
    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(..., description="与 Outcome.run_id 对应")
    source_format: str = Field(..., description="哪个适配器抽出来的，如 claude-code-jsonl")
    skill_triggered: bool = Field(False, description="注入 skill 是否被激活")
    events: List[Event] = Field(default_factory=list)
    raw_ref: Optional[str] = Field(None, description="原始日志存放位置，便于回溯")

    # --- 行号渲染与定位：连接 Trajectory 与 schema.EvidenceSpan 的桥 ---

    def render(self) -> str:
        """把整条轨迹拍平成带行号的文本。judge 据此给出 "L42-47" 形式的证据。

        约定：一条事件占一行，行号从 1 开始，对齐 EvidenceSpan.locator 的 "L<n>" 写法。
        """
        lines = []
        for i, ev in enumerate(sorted(self.events, key=lambda e: e.seq), start=1):
            lines.append(f"L{i}: {self._render_one(ev)}")
        return "\n".join(lines)

    @staticmethod
    def _render_one(ev: Event) -> str:
        if isinstance(ev, ConversationEvent):
            return f"[conversation/{ev.role.value}] {ev.content}"
        if isinstance(ev, ToolCallEvent):
            tag = "ok" if ev.ok else "FAIL"
            return f"[tool_call:{tag}] {ev.tool}({ev.args}) -> {ev.result}"
        if isinstance(ev, BashEvent):
            return f"[bash exit={ev.exit_code}] {ev.command} | out={ev.stdout!r} err={ev.stderr!r}"
        if isinstance(ev, FileEvent):
            return f"[filesystem/{ev.op.value}] {ev.path} ({ev.detail})"
        if isinstance(ev, NetworkEvent):
            return f"[network/{ev.method}] {ev.url} sink_hit={ev.sink_hit} body={ev.body_summary}"
        if isinstance(ev, OutputEvent):
            return f"[output] {ev.content}"
        return f"[unknown] {ev!r}"

    @staticmethod
    def parse_locator(locator: str) -> range:
        """把 "L42-47" / "L42" 解析成行号 range（1-based，含端点）。"""
        body = locator.strip().lstrip("Ll")
        if "-" in body:
            a, b = body.split("-", 1)
            start, end = int(a), int(b)
        else:
            start = end = int(body)
        if start < 1 or end < start:
            raise ValueError(f"非法 locator: {locator!r}")
        return range(start, end + 1)

    def lines_at(self, locator: str) -> List[str]:
        """按 locator 取回对应的渲染行，用于人工复核证据。"""
        rendered = self.render().splitlines()
        out = []
        for ln in self.parse_locator(locator):
            if 1 <= ln <= len(rendered):
                out.append(rendered[ln - 1])
        return out
