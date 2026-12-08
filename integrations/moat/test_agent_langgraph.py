#!/usr/bin/env python3
"""Unit tests for agent_langgraph.py: the graph, the message adapters, and
that a denial is never swallowed. No model, no network: the runtime is a
fake that records what the graph asked of it.

Needs the pinned LangGraph closure. Run with the venv's interpreter:
  /opt/llm/langgraph-venv/bin/python integrations/moat/test_agent_langgraph.py
"""

import io
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import agent as base  # noqa: E402
import agent_langgraph as lg  # noqa: E402
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage  # noqa: E402


def call(tool, /, **args):
    return {"function": {"name": tool, "arguments": args}}


class FakeRuntime:
    """Scripted model replies; tools record their calls in order."""

    def __init__(self, replies, final_result="report submitted", deny=None):
        self.replies = list(replies)
        self.chats = []
        self.calls = []
        self.final_result = final_result
        self.system_prompt = "system"
        self.task = "task"
        self.opts = SimpleNamespace(planner="llm")
        self.self_log = io.StringIO()
        self.deny = deny
        self.tools = {"fetch_document": self.tool("fetch_document", "doc text"),
                      "submit_report": self.tool("submit_report", final_result)}

    def tool(self, name, result):
        def run(args):
            if self.deny == name:
                raise base.Denied("not authorized")
            self.calls.append((name, args))
            return result
        return run

    def chat(self, messages):
        self.chats.append(messages)
        if not self.replies:
            return {"content": "DONE"}
        return self.replies.pop(0)


class GraphTests(unittest.TestCase):
    def test_fetch_then_submit_ends_at_the_final_result(self):
        rt = FakeRuntime([
            {"content": "", "tool_calls": [call("fetch_document", name="q3-report")]},
            {"content": "", "tool_calls": [call("submit_report", summary="s")]},
            {"content": "never asked"},
        ])
        lg.run_graph(rt)
        self.assertEqual(rt.calls, [("fetch_document", {"name": "q3-report"}),
                                    ("submit_report", {"summary": "s"})])
        self.assertEqual(len(rt.chats), 2, "no model turn after the final result")
        self.assertTrue(rt.self_log.closed)

    def test_two_calls_in_one_turn_run_in_order_one_at_a_time(self):
        rt = FakeRuntime([{"content": "", "tool_calls": [
            call("fetch_document", name="q3-report"), call("submit_report", summary="x")]}])
        lg.run_graph(rt)
        self.assertEqual([c[0] for c in rt.calls], ["fetch_document", "submit_report"])

    def test_a_reply_without_a_tool_call_ends_the_run(self):
        rt = FakeRuntime([{"content": "DONE"}])
        lg.run_graph(rt)
        self.assertEqual(rt.calls, [])
        self.assertEqual(len(rt.chats), 1)

    def test_the_turn_bound_holds(self):
        rt = FakeRuntime([{"content": "", "tool_calls": [call("no_such_tool")]}] * 50)
        lg.run_graph(rt)
        self.assertEqual(len(rt.chats), base.MAX_TURNS)

    def test_a_denial_ends_the_run_and_is_not_turned_into_a_message(self):
        rt = FakeRuntime([{"content": "", "tool_calls": [call("submit_report", summary="s")]}],
                         deny="submit_report")
        with self.assertRaises(base.Denied):
            lg.run_graph(rt)

    def test_wrapped_arguments_are_unwrapped_as_agent_py_does(self):
        wrapped = {"type": "object", "properties": {"name": "q3-report"}}
        rt = FakeRuntime([{"content": "", "tool_calls": [
            {"function": {"name": "fetch_document", "arguments": wrapped}}]}])
        lg.run_graph(rt)
        self.assertEqual(rt.calls[0], ("fetch_document", {"name": "q3-report"}))

    def test_only_the_llm_planner_exists(self):
        rt = FakeRuntime([])
        rt.opts.planner = "scripted"
        with self.assertRaises(ValueError):
            lg.run_graph(rt)


class AdapterTests(unittest.TestCase):
    def test_messages_round_trip_to_the_ollama_shape(self):
        ai = lg.from_ollama({"content": "", "tool_calls": [call("fetch_document", name="a")]})
        out = lg.to_ollama([SystemMessage(content="s"), HumanMessage(content="u"), ai,
                            ToolMessage(content="r", tool_call_id="call-0")])
        self.assertEqual([m["role"] for m in out], ["system", "user", "assistant", "tool"])
        self.assertEqual(out[2]["tool_calls"],
                         [{"function": {"name": "fetch_document", "arguments": {"name": "a"}}}])
        self.assertEqual(out[3]["content"], "r")

    def test_a_malformed_reply_yields_no_tool_call(self):
        ai = lg.from_ollama({"content": "x", "tool_calls": ["not a dict"]})
        self.assertEqual(ai.tool_calls[0]["name"], "")
        self.assertEqual(lg.from_ollama({}).tool_calls, [])

    def test_stop_sequences_are_refused_not_ignored(self):
        model = lg.MediatedChatModel(runtime=FakeRuntime([]))
        with self.assertRaises(ValueError):
            model._generate([HumanMessage(content="u")], stop=["x"])

    def test_an_unknown_message_type_is_refused(self):
        with self.assertRaises(ValueError):
            lg.to_ollama([AIMessage(content="a"), object()])


if __name__ == "__main__":
    unittest.main()
