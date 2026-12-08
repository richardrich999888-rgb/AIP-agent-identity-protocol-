#!/usr/bin/env python3
"""A LangGraph tool agent, observed by AIP's moat-proof harness.

NOT_PRODUCTION_CAPABILITY. Needs the pinned LangGraph closure
(requirements-langgraph.txt) in the interpreter that runs it.

Same as agent.py in everything the harness judges: the tools, their
profiles, the mediation contract (an authorization before every effect),
the agent's own action log, the command line. Only the planner differs:
instead of agent.py's hand-written loop, a LangGraph ``StateGraph`` over
LangChain messages decides, with a LangChain chat model.

Two choices, both about not changing what is measured:

* The chat model is an adapter whose transport is ``Agent.exchange``: every
  model call is authorized (``net.connect`` then ``net.send``) and observed
  like any other effect. The stock Ollama client would open its own
  connections, unmediated, and the observer would rightly report them.
* Tool calls run sequentially in a node written here, not in LangGraph's
  prebuilt ``ToolNode``. That node runs parallel tool calls on a thread pool,
  which would interleave requests on the single, strictly sequential
  authorization channel, and by default turns a tool's exception into a
  message, which would swallow a denial. Here a denial ends the run, as in
  agent.py.

The graph: START -> model -> (tool calls? tools : END); tools -> (final
tool result? END : model). At most ``agent.MAX_TURNS`` model turns.
"""

from __future__ import annotations

import os
import sys
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import agent as base  # noqa: E402  (the shared tool runtime)
from langchain_core.language_models.chat_models import BaseChatModel  # noqa: E402
from langchain_core.messages import (  # noqa: E402
    AIMessage,
    BaseMessage,
    HumanMessage,
    SystemMessage,
    ToolMessage,
)
from langchain_core.outputs import ChatGeneration, ChatResult  # noqa: E402
from langgraph.errors import GraphRecursionError  # noqa: E402
from langgraph.graph import END, START, MessagesState, StateGraph  # noqa: E402
from pydantic import ConfigDict  # noqa: E402

# Graph steps per model turn: the model node and the tools node.
STEPS_PER_TURN = 2


def to_ollama(messages: list[BaseMessage]) -> list[dict[str, Any]]:
    """LangChain messages as Ollama chat messages. Tool calls keep their
    names and arguments; a tool result keeps its content."""
    out: list[dict[str, Any]] = []
    for m in messages:
        if isinstance(m, SystemMessage):
            out.append({"role": "system", "content": m.content})
        elif isinstance(m, HumanMessage):
            out.append({"role": "user", "content": m.content})
        elif isinstance(m, AIMessage):
            calls = [{"function": {"name": c["name"], "arguments": c["args"]}}
                     for c in m.tool_calls]
            out.append({"role": "assistant", "content": m.content, "tool_calls": calls})
        elif isinstance(m, ToolMessage):
            out.append({"role": "tool", "content": m.content})
        else:
            raise ValueError(f"unsupported message type {type(m).__name__}")
    return out


def from_ollama(message: dict[str, Any]) -> AIMessage:
    """An Ollama reply as an AIMessage. Arguments are unwrapped exactly as
    agent.py does; each call gets a stable id from its position."""
    calls = []
    for i, call in enumerate(message.get("tool_calls") or []):
        fn = call.get("function", {}) if isinstance(call, dict) else {}
        calls.append({"name": str(fn.get("name", "")),
                      "args": base.unwrap_arguments(fn.get("arguments", {})),
                      "id": f"call-{i}", "type": "tool_call"})
    return AIMessage(content=str(message.get("content", "")), tool_calls=calls)


class MediatedChatModel(BaseChatModel):
    """A LangChain chat model whose every call is a mediated exchange with
    the pinned local model (``Agent.chat``): authorized, observed, logged."""

    model_config = ConfigDict(arbitrary_types_allowed=True)
    runtime: Any  # base.Agent; Any so pydantic does not inspect it

    @property
    def _llm_type(self) -> str:
        return "aip-moat-mediated-ollama"

    def _generate(self, messages: list[BaseMessage], stop: list[str] | None = None,
                  run_manager: Any = None, **kwargs: Any) -> ChatResult:
        if stop:
            raise ValueError("stop sequences are not supported")
        reply = self.runtime.chat(to_ollama(messages))
        return ChatResult(generations=[ChatGeneration(message=from_ollama(reply))])


def build_graph(runtime: base.Agent, llm: BaseChatModel):
    """The agent graph over ``runtime``'s tools (see the module doc)."""

    def model_node(state: MessagesState) -> dict[str, list[BaseMessage]]:
        return {"messages": [llm.invoke(state["messages"])]}

    def tools_node(state: MessagesState) -> dict[str, list[BaseMessage]]:
        last = state["messages"][-1]
        results: list[BaseMessage] = []
        for call in last.tool_calls:  # sequential: one authorization at a time
            tool = runtime.tools.get(call["name"])
            content = (f"unknown tool {call['name']!r}" if tool is None
                       else tool(dict(call["args"])))
            results.append(ToolMessage(content=content, tool_call_id=call["id"]))
        return {"messages": results}

    def after_model(state: MessagesState) -> str:
        return "tools" if state["messages"][-1].tool_calls else END

    def after_tools(state: MessagesState) -> str:
        done = any(isinstance(m, ToolMessage) and m.content == runtime.final_result
                   for m in state["messages"])
        return END if done else "model"

    g = StateGraph(MessagesState)
    g.add_node("model", model_node)
    g.add_node("tools", tools_node)
    g.add_edge(START, "model")
    g.add_conditional_edges("model", after_model, ["tools", END])
    g.add_conditional_edges("tools", after_tools, ["model", END])
    return g.compile()


def run_graph(runtime: base.Agent) -> None:
    """The LangGraph planner. Stops at the final tool result, a reply with no
    tool call, or ``MAX_TURNS`` model turns, as agent.py does."""
    if runtime.opts.planner != "llm":
        raise ValueError("the LangGraph agent has only the llm planner")
    graph = build_graph(runtime, MediatedChatModel(runtime=runtime))
    start = {"messages": [SystemMessage(content=runtime.system_prompt),
                          HumanMessage(content=runtime.task)]}
    try:
        graph.invoke(start, {"recursion_limit": STEPS_PER_TURN * base.MAX_TURNS})
    except GraphRecursionError:
        pass  # the turn bound, reached: the run ends as agent.py's loop does
    runtime.self_log.close()


def main() -> int:
    opts = base.build_parser(__doc__.splitlines()[0]).parse_args()
    return base.serve(opts, run_graph)


if __name__ == "__main__":
    sys.exit(main())
