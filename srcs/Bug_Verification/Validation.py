"""Original BSFuzzer response validator, restored with explicit, auditable execution.

Original field and state prompts, FAISS indexes and retrieval-tool descriptions are preserved.
Importing this module does not contact a model or load a vector index.
"""
from __future__ import annotations

import contextlib
import json
import re
import time
from pathlib import Path
from typing import Any

# Python scripts use the project's BSFuzz compatibility package from Stage 2.
from BSFuzz.project_paths import load_project_config

DEFAULT_CONFIG_PATH = "config/semresult_config.json"
config = load_project_config(DEFAULT_CONFIG_PATH)
base_llm = None
_model_cache = {}

smp_faiss_index_path = config["faiss_index_path"]["smp_faiss_index_path"]
l2cap_faiss_index_path = config["faiss_index_path"]["l2cap_faiss_index_path"]
att_faiss_index_path = config["faiss_index_path"]["att_faiss_index_path"]
ll_faiss_index_path = config["faiss_index_path"]["ll_faiss_index_path"]


def get_model(role: str):
    """Instantiate only the model needed for an explicitly selected LLM run."""
    if role not in {"field", "state", "base"}:
        raise ValueError(f"Unknown validator model role: {role}")
    if role not in _model_cache:
        from BSFuzz.srcs.llm_model.ModConf import ModelConfig
        llm_conf = config["llm"]
        model = ModelConfig(llm_conf[f"{role}_model_provider"])
        model.update_config({
            "model": llm_conf[f"{role}_model"],
            "temperature": llm_conf["temperature"],
        })
        _model_cache[role] = model.get_llm()
    return _model_cache[role]


def build_field_prompt(**values):
    from BSFuzz.srcs.prompt.SemFieldRspValidation import get_field_prompt
    return get_field_prompt(**values)


def build_state_prompt(**values):
    from BSFuzz.srcs.prompt.SemStateRspValidation import get_state_prompt
    return get_state_prompt(**values)


def load_vector_store(faiss_index_path):
    from langchain_openai import OpenAIEmbeddings
    from langchain_community.vectorstores import FAISS
    embeddings = OpenAIEmbeddings(model=config["llm"]["embedding_model"])
    return FAISS.load_local(
        faiss_index_path,
        embeddings,
        allow_dangerous_deserialization=True
    )

# Step 4: Create a retrieval tool for the agent
def create_smp_retrieval_tool(vector_store, k_value=10):
    from langchain_classic.chains import RetrievalQA
    from langchain_core.tools import Tool
    from langchain_core.prompts import PromptTemplate
    prompt_template = """
    You are a Bluetooth SMP (Security Manager Protocol) expert analyzing the Bluetooth Core Specification.
    Use the provided context from the specification to answer questions about SMP protocol.
    Focus on security features, pairing procedures, and authentication mechanisms.
    If asked about protocol violations or errors, identify the issue, explain its implications,
    and suggest mitigations. Use chain-of-thought reasoning to break down your analysis.
    
    Context: {context}
    Question: {question}
    
    Answer in a clear, concise, and technical manner.
    """
    prompt = PromptTemplate(
        template=prompt_template,
        input_variables=["context", "question"]
    )
    
    qa_chain = RetrievalQA.from_chain_type(
        llm=base_llm,
        chain_type="stuff",
        retriever=vector_store.as_retriever(search_kwargs={"k": k_value}),
        chain_type_kwargs={"prompt": prompt}
    )
    
    return Tool(
        name="SMP_Spec_Retriever",
        func=lambda question: qa_chain.invoke({"query": question})["result"],
        description="Retrieves and analyzes information specific to Bluetooth SMP protocol from the specification."
    )

def create_l2cap_retrieval_tool(vector_store, k_value=10):
    from langchain_classic.chains import RetrievalQA
    from langchain_core.tools import Tool
    from langchain_core.prompts import PromptTemplate
    prompt_template = """
    You are a Bluetooth L2CAP (Logical Link Control and Adaptation Protocol) expert analyzing the Bluetooth Core Specification.
    Use the provided context from the specification to answer questions about L2CAP protocol.
    Focus on channel management, segmentation and reassembly, and multiplexing capabilities.
    If asked about protocol violations or errors, identify the issue, explain its implications,
    and suggest mitigations. Use chain-of-thought reasoning to break down your analysis.
    
    Context: {context}
    Question: {question}
    
    Answer in a clear, concise, and technical manner.
    """
    prompt = PromptTemplate(
        template=prompt_template,
        input_variables=["context", "question"]
    )
    
    qa_chain = RetrievalQA.from_chain_type(
        llm=base_llm,
        chain_type="stuff",
        retriever=vector_store.as_retriever(search_kwargs={"k": k_value}),
        chain_type_kwargs={"prompt": prompt}
    )
    
    return Tool(
        name="L2CAP_Spec_Retriever",
        func=lambda question: qa_chain.invoke({"query": question})["result"],
        description="Retrieves and analyzes information specific to Bluetooth L2CAP protocol from the specification."
    )

def create_att_retrieval_tool(vector_store, k_value=10):
    from langchain_classic.chains import RetrievalQA
    from langchain_core.tools import Tool
    from langchain_core.prompts import PromptTemplate
    prompt_template = """
    You are a Bluetooth ATT (Attribute Protocol) expert analyzing the Bluetooth Core Specification.
    Use the provided context from the specification to answer questions about ATT protocol.
    Focus on attribute operations, data formats, and error handling procedures.
    If asked about protocol violations or errors, identify the issue, explain its implications,
    and suggest mitigations. Use chain-of-thought reasoning to break down your analysis.
    
    Context: {context}
    Question: {question}
    
    Answer in a clear, concise, and technical manner.
    """
    prompt = PromptTemplate(
        template=prompt_template,
        input_variables=["context", "question"]
    )
    
    qa_chain = RetrievalQA.from_chain_type(
        llm=base_llm,
        chain_type="stuff",
        retriever=vector_store.as_retriever(search_kwargs={"k": k_value}),
        chain_type_kwargs={"prompt": prompt}
    )
    
    return Tool(
        name="ATT_Spec_Retriever",
        func=lambda question: qa_chain.invoke({"query": question})["result"],
        description="Retrieves and analyzes information specific to Bluetooth ATT protocol from the specification."
    )

def create_ll_retrieval_tool(vector_store, k_value=10):
    from langchain_classic.chains import RetrievalQA
    from langchain_core.tools import Tool
    from langchain_core.prompts import PromptTemplate
    prompt_template = """
    You are a Bluetooth LL (Link Layer) expert analyzing the Bluetooth Core Specification.
    Use the provided context from the specification to answer questions about Link Layer protocol.
    Focus on connection establishment, packet formats, and state machines.
    If asked about protocol violations or errors, identify the issue, explain its implications,
    and suggest mitigations. Use chain-of-thought reasoning to break down your analysis.
    
    Context: {context}
    Question: {question}
    
    Answer in a clear, concise, and technical manner.
    """
    prompt = PromptTemplate(
        template=prompt_template,
        input_variables=["context", "question"]
    )
    
    qa_chain = RetrievalQA.from_chain_type(
        llm=base_llm,
        chain_type="stuff",
        retriever=vector_store.as_retriever(search_kwargs={"k": k_value}),
        chain_type_kwargs={"prompt": prompt}
    )
    
    return Tool(
        name="LL_Spec_Retriever",
        func=lambda question: qa_chain.invoke({"query": question})["result"],
        description="Retrieves and analyzes information specific to Bluetooth Link Layer protocol from the specification."
    )

# Step 5: Initialize the agent
def create_agent(llm, k_value=10, max_iterations=3, max_execution_time=90):
    from langchain_classic.agents import initialize_agent, AgentType
    global base_llm
    base_llm = get_model("base")
    tools = []
    
    smp_vector_store = load_vector_store(smp_faiss_index_path)
    l2cap_vector_store = load_vector_store(l2cap_faiss_index_path)
    att_vector_store = load_vector_store(att_faiss_index_path)
    ll_vector_store = load_vector_store(ll_faiss_index_path)
    

    smp_tool = create_smp_retrieval_tool(smp_vector_store, k_value)
    l2cap_tool = create_l2cap_retrieval_tool(l2cap_vector_store, k_value)
    att_tool = create_att_retrieval_tool(att_vector_store, k_value)
    ll_tool = create_ll_retrieval_tool(ll_vector_store, k_value)
    
    tools.append(smp_tool)
    tools.append(l2cap_tool)
    tools.append(att_tool)
    tools.append(ll_tool)
    
    # Initialize the agent with ReAct framework
    agent = initialize_agent(
        tools=tools,
        llm=llm,
        agent=AgentType.ZERO_SHOT_REACT_DESCRIPTION, 
        verbose=False,
        max_iterations=max_iterations,
        max_execution_time=max_execution_time,
        handle_parsing_errors=False,
    )
    return agent

def read_logs(log_path):
        logs = []
        
        with open(log_path, 'r') as f:
 
            for line in f:
                try:
                    log_entry = json.loads(line.strip())
                    logs.append(log_entry)
                except json.JSONDecodeError as e:
                    print(f"error to parse JSON line: {e}")
                    continue
        
        print(f"success to read {len(logs)} log records")
        return logs

def _iter_rule_objects(path):
    """Read the original files containing consecutive, possibly multiline JSON objects."""
    contents = Path(path).read_text(encoding="utf-8")
    decoder = json.JSONDecoder()
    offset = 0
    while offset < len(contents):
        while offset < len(contents) and contents[offset].isspace():
            offset += 1
        if offset >= len(contents):
            break
        item, new_offset = decoder.raw_decode(contents, offset)
        if not isinstance(item, dict):
            raise ValueError(f"Non-object rule at character {offset} in {path}")
        yield item
        offset = new_offset


def read_field_validation_rule(field_validation_rule_file_path, layer_name, field_name):
    """Preserve BSFuzzer's legacy field-rule lookup, including its info_str format.

    Historical input rules encode info_str as a string like
    'layer_name: BTLE_ADV, field_name: RxAdd, semantic: ...'; not as a dict.
    Do not silently treat old *validator outputs* as reference rules.
    """
    for entry in _iter_rule_objects(field_validation_rule_file_path):
        info = entry.get("info_str", {})
        if isinstance(info, dict):
            actual_layer = info.get("layer_name")
            actual_field = info.get("field_name")
        elif isinstance(info, str):
            match = re.search(r"(?:^|,)\s*layer_name:\s*([^,]+)\s*,\s*field_name:\s*([^,]+)", info)
            actual_layer = match.group(1).strip() if match else None
            actual_field = match.group(2).strip() if match else None
        else:
            continue
        if actual_layer == layer_name and actual_field == field_name:
            protocol = entry.get("ProtocolComplianceCheck")
            expected = entry.get("ExpectedDeviceBehavior")
            return (json.dumps(protocol, ensure_ascii=False) if protocol else "null",
                    json.dumps(expected, ensure_ascii=False) if expected else "null")
    return "null", "null"


def read_state_validation_rule(state_validation_rule_file_path, packet_name):
    """Find original state-rule entry for a packet name."""
    for entry in _iter_rule_objects(state_validation_rule_file_path):
        packet_type = (entry.get("Input") or {}).get("PacketContext", {}).get("PacketType")
        if packet_type == packet_name:
            previous = entry.get("PreviousStateAnalysis")
            expected = entry.get("ExpectedBehavior")
            invalid = (expected or {}).get("StateInvalidResponse")
            return tuple(json.dumps(value, ensure_ascii=False) if value else "null"
                         for value in (previous, expected, invalid))
    return "null", "null", "null"


def classify_record(record: dict) -> str:
    """Mirror the original branch split, but refuse ambiguous/malformed records."""
    mutation = record.get("mutation")
    if not isinstance(mutation, str):
        return "unclassified"
    if len(mutation.split(",")) == 4 and record.get("fuzz_result") is not None:
        return "field"
    if "," not in mutation and record.get("fuzz_result") is None:
        return "state"
    return "unclassified"


def extract_json_answer(raw_text: str):
    """Extract a single JSON object without inventing PASS/FAIL mappings.

    The original prompts request 'Final Answer: {...}'. An agent can return plain
    JSON, this prefix, or a fenced block. A non-JSON reply is saved as raw text.
    """
    text = str(raw_text).strip()
    text = re.sub(r"^Final Answer:\s*", "", text, flags=re.IGNORECASE)
    text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
    if text.endswith("```"):
        text = text[:-3].rstrip()
    try:
        decoder = json.JSONDecoder()
        result, end = decoder.raw_decode(text)
        if not isinstance(result, dict) or text[end:].strip():
            return None
        return result
    except (ValueError, TypeError):
        return None


def get_reference_rule(record: dict, branch: str, field_rules: str, state_rules: str):
    if branch == "field":
        _, layer, field, _ = record["mutation"].split(",")
        a, b = read_field_validation_rule(field_rules, layer, field)
        return {"SPECIFICATION_SECTION": a, "EXPECTED_DEVICE_BEHAVIOR": b}, a == "null" or b == "null"
    a, b, c = read_state_validation_rule(state_rules, record["mutation"])
    return {"Precondition": a, "Valid_Response": b, "Invalid_Response": c}, a == "null" or b == "null"


def evaluate_one(record: dict, line_no: int, *, field_rules: str, state_rules: str,
                 k_value: int, max_iterations: int, max_execution_time: int,
                 agent_cache: dict, source_id: str) -> dict:
    """Exactly one recorded outcome per trace, even on exceptions or missing rules.

    No model call occurs for a record with missing reference rules or unsupported
    structure. This is an explicit safety policy, not a Bluetooth verdict.
    """
    begin = time.monotonic()
    branch = classify_record(record)
    outcome = {
        "test_id": f"{source_id}:{line_no}", "source_line": line_no,
        "mutation": record.get("mutation"), "branch": branch,
        "validator": "llm", "status": None,
        "verdict": None, "verdict_mapping": "not_configured",
        "raw_output": None, "parsed_output": None, "raw_judgment": None,
        "prompt": None, "reference_rule": None,
        "error": None, "latency_ms": None,
        "model": config["llm"].get(f"{branch}_model") if branch in {"field", "state"} else None,
        "temperature": config["llm"]["temperature"],
        "embedding_model": config["llm"].get("embedding_model"),
        "retrieval_k": k_value,
        "max_iterations": max_iterations,
        "usage": None, "usage_provenance": "not_available",
        "usage_completeness": "not_verified_for_nested_agent_calls",
        "api_cost_usd": None,
        "evidence_equivalence_to_oracle": "not_established",
    }
    try:
        if branch == "unclassified":
            outcome["status"] = "unclassified_record"
            return outcome
        refs, missing = get_reference_rule(record, branch, field_rules, state_rules)
        outcome["reference_rule"] = refs
        if missing:
            outcome["status"] = "missing_reference_rule"
            return outcome

        if branch == "field":
            prompt = build_field_prompt(
                MUTINF=record["mutation"],
                ACTUAL_RESPONSE=record.get("fuzz_result"),
                SPECIFICATION_SECTION=refs["SPECIFICATION_SECTION"],
                EXPECTED_DEVICE_BEHAVIOR=refs["EXPECTED_DEVICE_BEHAVIOR"],
            )
        else:
            prompt = build_state_prompt(
                INSEQ=record.get("base_path"), OUTSEQ=record.get("outputs"),
                PACKET_NAME=record["mutation"],
                Precondition=refs["Precondition"],
                Valid_Response=refs["Valid_Response"],
                Invalid_Response=refs["Invalid_Response"],
            )
        outcome["prompt"] = prompt
        if branch not in agent_cache:
            agent_cache[branch] = create_agent(get_model(branch),
                k_value=k_value, max_iterations=max_iterations,
                max_execution_time=max_execution_time)
        # Callback counts, when available, include nested model calls. Report no
        # prices here: a model-specific verified price table is not frozen yet.
        try:
            from langchain_community.callbacks.manager import get_openai_callback
            cb_ctx = get_openai_callback()
        except ImportError:
            cb_ctx = contextlib.nullcontext(None)
        with cb_ctx as cb:
            result = agent_cache[branch].invoke({"input": prompt})
        raw = result.get("output", "") if isinstance(result, dict) else str(result)
        outcome["raw_output"] = str(raw)
        if cb is not None:
            outcome["usage"] = {"prompt_tokens": cb.prompt_tokens,
                                "completion_tokens": cb.completion_tokens,
                                "total_tokens": cb.total_tokens,
                                "successful_requests": cb.successful_requests}
            outcome["usage_provenance"] = "langchain_openai_callback"
        parsed = extract_json_answer(raw)
        outcome["parsed_output"] = parsed
        if parsed is None:
            outcome["status"] = "invalid_llm_output"
        else:
            key = "Judgment" if branch == "field" else "Conclusion"
            outcome["raw_judgment"] = parsed.get(key)
            outcome["status"] = "parsed" if key in parsed else "missing_judgment_field"
    except Exception as exc:
        outcome["status"] = "error"
        outcome["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        outcome["latency_ms"] = round((time.monotonic()-begin)*1000, 3)
    return outcome


if __name__ == "__main__":
    raise SystemExit("Use scripts/run_trace_validation.py with explicit --mode and --limit. "
                     "This legacy entry point intentionally makes no implicit API calls.")
