import streamlit as st
import threading
import queue
import time
import os
import subprocess
from pathlib import Path
from crewai import Agent, Task, Crew

st.set_page_config(page_title="CrewAI Sentinel", layout="wide")


def load_env_from_file():
    env_path = Path(__file__).resolve().parents[1] / ".env"
    if not env_path.exists():
        return

    for line in env_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        normalized = stripped
        if normalized.startswith("export "):
            normalized = normalized[len("export "):].strip()

        if "=" not in normalized:
            continue

        key, raw_value = normalized.split("=", 1)
        parsed_key = key.strip()
        if not parsed_key:
            continue

        value = raw_value.strip().strip('"').strip("'")
        if value and parsed_key not in os.environ:
            os.environ[parsed_key] = value


def normalize_model_name(raw_model):
    model = (raw_model or "").strip()
    if not model:
        return "google/gemini-2.5-flash-lite"

    if "/" in model:
        return model

    lowered = model.lower()
    if lowered.startswith("gemini"):
        return f"google/{model}"
    if lowered.startswith("gpt") or lowered.startswith("o"):
        return f"openai/{model}"
    return model


load_env_from_file()
ACTIVE_MODEL = normalize_model_name(os.getenv("MODEL"))
MODEL_PROVIDER = ACTIVE_MODEL.split("/", 1)[0].lower() if "/" in ACTIVE_MODEL else ""

if MODEL_PROVIDER == "google" and not os.getenv("GOOGLE_API_KEY"):
    st.title("CrewAI Network Sentinel")
    st.error("Missing GOOGLE_API_KEY. Add it to your .env file in the project root.")
    st.info("Example: GOOGLE_API_KEY=...")
    st.stop()

if MODEL_PROVIDER == "openai" and not os.getenv("OPENAI_API_KEY"):
    st.title("CrewAI Network Sentinel")
    st.error("Missing OPENAI_API_KEY. Add it to your .env file in the project root.")
    st.info("Example: OPENAI_API_KEY=sk-...")
    st.stop()

# --- SETUP & STATE ---
if 'logs' not in st.session_state:
    st.session_state.logs = []
if 'alerts' not in st.session_state:
    st.session_state.alerts = []
if 'event_timestamps' not in st.session_state:
    st.session_state.event_timestamps = []
if 'last_enqueue_ts' not in st.session_state:
    st.session_state.last_enqueue_ts = 0.0
if 'token_safety' not in st.session_state:
    st.session_state.token_safety = {
        "cooldown_seconds": 5,
        "max_events_per_minute": 8,
        "max_queue_size": 20,
    }
if 'pending_alert_seq' not in st.session_state:
    st.session_state.pending_alert_seq = 0


@st.cache_resource
def get_runtime():
    activity_queue = queue.Queue()
    scan_queue = queue.Queue()
    result_queue = queue.Queue()

    scan_config = {
        "enabled": True,
        "interval_seconds": 3600,
        "last_scan_ts": 0.0,
        "max_scan_queue_size": 5,
    }

    demo_threat_snapshot = (
        "DEMO_FORCE_THREAT | host=demo-host | "
        "matched_process_tokens=['keylogger', 'agenttesla'] | "
        "suspicious_files=['C:\\Windows\\System32\\keylog.dll']"
    )

    security_agent = Agent(
        role='SOC Analyst',
        goal='Identify if activity is malicious.',
        backstory='Security expert specializing in rapid threat triage.',
        llm=ACTIVE_MODEL,
        verbose=True
    )

    malware_scan_agent = Agent(
        role='Endpoint Malware Hunter',
        goal='Identify early indicators of malware or keyloggers on the host.',
        backstory='Blue-team analyst focused on practical endpoint threat detection.',
        llm=ACTIVE_MODEL,
        verbose=True
    )

    brain_response_agent = Agent(
        role='Incident Response Planner',
        goal='Create a short, actionable containment plan from security verdicts.',
        backstory='SOC incident responder focused on immediate containment and recovery guidance.',
        llm=ACTIVE_MODEL,
        verbose=True
    )

    reviewer_agent = Agent(
        role='Plan Reviewer',
        goal='Assess incident response plans for clarity and feasibility.',
        backstory='Experienced SOC analyst who validates that containment actions are practical and safe.',
        llm=ACTIVE_MODEL,
        verbose=True,
    )

    operator_agent = Agent(
        role='Incident Response Operator',
        goal='Execute approved containment plans with clear actions and evidence collection.',
        backstory='Operational responder translating plans into discrete steps and documenting outcomes.',
        llm=ACTIVE_MODEL,
        verbose=True,
    )

    def parse_threat_level_from_plan(plan_text):
        if not plan_text:
            return "medium"
        for line in plan_text.splitlines():
            if "THREAT LEVEL" in line.upper():
                if ":" in line:
                    _, raw_level = line.split(":", 1)
                    level = raw_level.strip().lower()
                    if level in {"low", "medium", "high"}:
                        return level
        return "medium"

    def build_response_plan(event_data, verdict):
        verdict_text = str(verdict)
        task = Task(
            description=(
                "You are given a security event and its verdict. "
                "Create a short protection plan with 2-3 concrete actions. "
                "Prefer immediate containment actions such as quarantine email, "
                "block connection, isolate host, disable account, and collect forensic evidence. "
                "Include a line that begins with 'Threat Level:' followed by low, medium, or high. "
                "Keep it concise and operational.\n\n"
                f"Event: {event_data}\n"
                f"Verdict: {verdict_text}"
            ),
            expected_output="A concise 2-3 step protection plan.",
            agent=brain_response_agent,
        )
        crew = Crew(agents=[brain_response_agent], tasks=[task])
        plan_result = crew.kickoff()
        raw = getattr(plan_result, "raw", str(plan_result))
        return {
            "plan": raw,
            "threat_level": parse_threat_level_from_plan(raw),
        }

    def kickoff_agent(agent, description, expected_output):
        task = Task(
            description=description,
            expected_output=expected_output,
            agent=agent,
        )
        crew = Crew(agents=[agent], tasks=[task])
        result = crew.kickoff()
        return getattr(result, "raw", str(result))

    def review_response_plan(plan_text, event_data):
        description = (
            "Review the proposed response plan and decide if it makes sense. "
            "Return either APPROVE or REJECT followed by a brief rationale. "
            f"Event data: {event_data}\nPlan: {plan_text}"
        )
        return kickoff_agent(
            reviewer_agent,
            description,
            expected_output="APPROVE or REJECT with a short reason.",
        )

    def execute_response_plan(plan_text, event_data):
        description = (
            "You are an operator executing an approved incident response plan. "
            "Summarize the discrete steps you performed, evidence collected, and any follow-on actions. "
            f"Event data: {event_data}\nPlan: {plan_text}"
        )
        return kickoff_agent(
            operator_agent,
            description,
            expected_output="Summary of executed steps and tangible outcomes.",
        )

    def is_review_approval(review_text):
        normalized = (review_text or "").strip().upper()
        return normalized.startswith("APPROVE")

    def orchestrate_response_plan(event_data, verdict):
        attempts = 0
        context_event = event_data
        last_review = ""
        final_plan = ""
        final_level = "medium"
        while attempts < 3:
            attempts += 1
            plan_info = build_response_plan(context_event, verdict)
            final_plan = plan_info.get("plan")
            final_level = plan_info.get("threat_level", "medium")
            review_result = review_response_plan(final_plan, event_data)
            last_review = review_result
            if is_review_approval(review_result):
                if final_level == "high":
                    return {
                        "plan": final_plan,
                        "threat_level": final_level,
                        "review_summary": review_result,
                        "approved": True,
                        "human_confirmation_needed": True,
                        "human_confirmation_reason": "High threat level requires human approval before execution.",
                        "operator_result": None,
                        "attempts": attempts,
                    }
                operator_result = execute_response_plan(final_plan, event_data)
                return {
                    "plan": final_plan,
                    "threat_level": final_level,
                    "review_summary": review_result,
                    "approved": True,
                    "human_confirmation_needed": False,
                    "human_confirmation_reason": "",
                    "operator_result": operator_result,
                    "attempts": attempts,
                }
            context_event = (
                f"{event_data}\nReviewer feedback: {review_result}"
            )
        return {
            "plan": final_plan,
            "threat_level": final_level,
            "review_summary": last_review,
            "approved": False,
            "human_confirmation_needed": True,
            "human_confirmation_reason": "Reviewer loop exhausted without approval.",
            "operator_result": None,
            "attempts": attempts,
        }

    def should_generate_response_plan(verdict_text):
        return "THREAT" in str(verdict_text).upper()

    def build_system_scan_snapshot():
        suspicious_process_tokens = [
            "keylogger",
            "mimikatz",
            "powersploit",
            "meterpreter",
            "njrat",
            "remcos",
            "agenttesla",
        ]

        try:
            if os.name == "nt":
                process_output = subprocess.check_output(
                    ["tasklist"],
                    text=True,
                    timeout=10,
                    stderr=subprocess.STDOUT,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            else:
                process_output = subprocess.check_output(
                    ["ps", "aux"],
                    text=True,
                    timeout=10,
                    stderr=subprocess.STDOUT,
                )
        except Exception as exc:
            process_output = f"process list unavailable: {exc}"

        lowered_processes = process_output.lower()
        matched_tokens = [
            token for token in suspicious_process_tokens if token in lowered_processes
        ]

        suspicious_file_paths = []
        for path in [
            r"C:\\Windows\\System32\\keylog.dll",
            r"C:\\ProgramData\\svchost_update.exe",
            r"C:\\Users\\Public\\startup.vbs",
        ]:
            if os.path.exists(path):
                suspicious_file_paths.append(path)

        return (
            f"host={os.getenv('COMPUTERNAME', 'unknown-host')} | "
            f"matched_process_tokens={matched_tokens or ['none']} | "
            f"suspicious_files={suspicious_file_paths or ['none']}"
        )

    def crew_worker():
        while True:
            item = activity_queue.get()
            try:
                if item is None:
                    return

                event_id = item.get("id") if isinstance(item, dict) else None
                payload = item.get("payload") if isinstance(item, dict) else item

                task = Task(
                    description=f"Analyze: {payload}. Is this a threat? Return ONLY: 'SAFE' or 'THREAT' followed by a short reason.",
                    expected_output="Short verdict string.",
                    agent=security_agent
                )
                crew = Crew(agents=[security_agent], tasks=[task])
                result = crew.kickoff()
                verdict = getattr(result, "raw", str(result))
                plan_context = None
                if should_generate_response_plan(verdict):
                    try:
                        plan_context = orchestrate_response_plan(payload, verdict)
                    except Exception as plan_exc:
                        plan_context = {
                            "plan": None,
                            "review_summary": f"Plan generation failed: {plan_exc}",
                            "approved": False,
                            "human_confirmation_needed": False,
                            "human_confirmation_reason": "",
                            "threat_level": "unknown",
                            "operator_result": None,
                            "attempts": 0,
                        }
                plan_status = "skipped"
                if plan_context:
                    if plan_context.get("human_confirmation_needed"):
                        plan_status = "awaiting_human_confirmation"
                    elif plan_context.get("approved"):
                        plan_status = "approved"
                result_queue.put({
                    "id": event_id,
                    "data": payload,
                    "verdict": verdict,
                    "response_plan": plan_context["plan"] if plan_context else None,
                    "plan_status": plan_status,
                    "review_summary": plan_context["review_summary"] if plan_context else "",
                    "review_attempts": plan_context["attempts"] if plan_context else 0,
                    "human_confirmation_needed": plan_context["human_confirmation_needed"] if plan_context else False,
                    "human_confirmation_reason": plan_context["human_confirmation_reason"] if plan_context else "",
                    "threat_level": plan_context["threat_level"] if plan_context else "unknown",
                    "operator_result": plan_context["operator_result"] if plan_context else None,
                    "ts": time.time(),
                    "pending": False,
                })
            except Exception as exc:
                result_queue.put({
                    "id": event_id if 'event_id' in locals() else None,
                    "data": payload if 'payload' in locals() else str(item),
                    "verdict": f"ERROR: {exc}",
                    "response_plan": "No plan available because analysis failed.",
                    "ts": time.time(),
                    "pending": False,
                })
            finally:
                activity_queue.task_done()

    def scan_worker():
        while True:
            snapshot = scan_queue.get()
            try:
                if snapshot is None:
                    return

                if "DEMO_FORCE_THREAT" in snapshot:
                    demo_verdict = "THREAT: Demo mode detected keylogger and malware indicators."
                    plan_context = orchestrate_response_plan(snapshot, demo_verdict)
                    plan_status = "skipped"
                    if plan_context.get("human_confirmation_needed"):
                        plan_status = "awaiting_human_confirmation"
                    elif plan_context.get("approved"):
                        plan_status = "approved"
                    result_queue.put({
                        "data": f"Scheduled endpoint scan | {snapshot}",
                        "verdict": demo_verdict,
                        "response_plan": plan_context["plan"],
                        "plan_status": plan_status,
                        "review_summary": plan_context.get("review_summary", ""),
                        "review_attempts": plan_context.get("attempts", 0),
                        "human_confirmation_needed": plan_context.get("human_confirmation_needed", False),
                        "human_confirmation_reason": plan_context.get("human_confirmation_reason", ""),
                        "threat_level": plan_context.get("threat_level", "unknown"),
                        "operator_result": plan_context.get("operator_result"),
                        "ts": time.time(),
                    })
                    continue

                task = Task(
                    description=(
                        "Analyze this endpoint security scan snapshot for malware/keylogger indicators: "
                        f"{snapshot}. Return ONLY: 'SAFE' or 'THREAT' followed by a short reason."
                    ),
                    expected_output="Short verdict string.",
                    agent=malware_scan_agent
                )
                crew = Crew(agents=[malware_scan_agent], tasks=[task])
                result = crew.kickoff()
                verdict = getattr(result, "raw", str(result))
                plan_context = None
                if should_generate_response_plan(verdict):
                    try:
                        plan_context = orchestrate_response_plan(snapshot, verdict)
                    except Exception as plan_exc:
                        plan_context = {
                            "plan": None,
                            "review_summary": f"Plan generation failed: {plan_exc}",
                            "approved": False,
                            "human_confirmation_needed": False,
                            "human_confirmation_reason": "",
                            "threat_level": "unknown",
                            "operator_result": None,
                            "attempts": 0,
                        }
                plan_status = "skipped"
                if plan_context:
                    if plan_context.get("human_confirmation_needed"):
                        plan_status = "awaiting_human_confirmation"
                    elif plan_context.get("approved"):
                        plan_status = "approved"
                result_queue.put({
                    "data": f"Scheduled endpoint scan | {snapshot}",
                    "verdict": verdict,
                    "response_plan": plan_context["plan"] if plan_context else None,
                    "plan_status": plan_status,
                    "review_summary": plan_context["review_summary"] if plan_context else "",
                    "review_attempts": plan_context["attempts"] if plan_context else 0,
                    "human_confirmation_needed": plan_context["human_confirmation_needed"] if plan_context else False,
                    "human_confirmation_reason": plan_context["human_confirmation_reason"] if plan_context else "",
                    "threat_level": plan_context["threat_level"] if plan_context else "unknown",
                    "operator_result": plan_context["operator_result"] if plan_context else None,
                    "ts": time.time(),
                })
            except Exception as exc:
                result_queue.put({
                    "data": f"Scheduled endpoint scan | {snapshot}",
                    "verdict": f"ERROR: {exc}",
                    "response_plan": "No plan available because scan analysis failed.",
                    "ts": time.time(),
                })
            finally:
                scan_queue.task_done()

    def scan_scheduler():
        while True:
            try:
                if not scan_config["enabled"]:
                    time.sleep(1)
                    continue

                now_ts = time.time()
                interval_seconds = max(5, int(scan_config["interval_seconds"]))
                due = now_ts - scan_config["last_scan_ts"] >= interval_seconds

                if due:
                    if scan_queue.qsize() < scan_config["max_scan_queue_size"]:
                        scan_queue.put(build_system_scan_snapshot())
                    scan_config["last_scan_ts"] = now_ts
                time.sleep(1)
            except Exception:
                time.sleep(2)

    threat_thread = threading.Thread(target=crew_worker, daemon=True)
    threat_thread.start()

    scan_thread = threading.Thread(target=scan_worker, daemon=True)
    scan_thread.start()

    scheduler_thread = threading.Thread(target=scan_scheduler, daemon=True)
    scheduler_thread.start()

    return {
        "activity_queue": activity_queue,
        "scan_queue": scan_queue,
        "result_queue": result_queue,
        "worker_thread": threat_thread,
        "scan_thread": scan_thread,
        "scheduler_thread": scheduler_thread,
        "scan_config": scan_config,
        "build_system_scan_snapshot": build_system_scan_snapshot,
        "demo_threat_snapshot": demo_threat_snapshot,
        "orchestrate_response_plan": orchestrate_response_plan,
        "execute_response_plan": execute_response_plan,
    }


runtime = get_runtime()
activity_queue = runtime["activity_queue"]
scan_queue = runtime["scan_queue"]
result_queue = runtime["result_queue"]


def trim_event_window(now_ts):
    window_start = now_ts - 60
    st.session_state.event_timestamps = [
        ts for ts in st.session_state.event_timestamps if ts >= window_start
    ]


def guarded_enqueue(payload):
    now_ts = time.time()
    trim_event_window(now_ts)

    cooldown_seconds = st.session_state.token_safety["cooldown_seconds"]
    max_events_per_minute = st.session_state.token_safety["max_events_per_minute"]
    max_queue_size = st.session_state.token_safety["max_queue_size"]

    elapsed = now_ts - st.session_state.last_enqueue_ts
    remaining_cooldown = cooldown_seconds - elapsed
    if remaining_cooldown > 0:
        st.warning(
            f"Token safety cooldown active. Try again in {remaining_cooldown:.1f} seconds."
        )
        return False

    if len(st.session_state.event_timestamps) >= max_events_per_minute:
        st.warning(
            "Per-minute event limit reached. Wait a few seconds before submitting more events."
        )
        return False

    queue_size = activity_queue.qsize()
    if queue_size >= max_queue_size:
        st.warning(
            f"Queue backpressure active ({queue_size}/{max_queue_size}). Wait for analysis to catch up."
        )
        return False

    st.session_state.pending_alert_seq += 1
    alert_id = st.session_state.pending_alert_seq

    st.session_state.alerts.insert(0, {
        "id": alert_id,
        "data": payload,
        "verdict": "QUEUED: awaiting analysis",
        "response_plan": "PENDING: awaiting response plan",
        "ts": now_ts,
        "pending": True,
    })

    activity_queue.put({"id": alert_id, "payload": payload})
    st.session_state.event_timestamps.append(now_ts)
    st.session_state.last_enqueue_ts = now_ts
    return True


def drain_results():
    updates = 0
    while True:
        try:
            result = result_queue.get_nowait()
        except queue.Empty:
            break
        result_id = result.get("id")
        replaced = False

        if result_id is not None:
            for idx, alert in enumerate(st.session_state.alerts):
                if alert.get("id") == result_id:
                    st.session_state.alerts[idx].update(result)
                    replaced = True
                    break

        if not replaced:
            st.session_state.alerts.insert(0, result)
        updates += 1
    return updates


new_updates = drain_results()
st.title("🛡️ Network Sentinel")

col1, col2 = st.columns([1, 2])

with col1:
    st.header("Activity Feed")
    st.caption(f"Model: {ACTIVE_MODEL}")

    if st.button("Refresh Analysis"):
        st.session_state.filter_human_alerts = False
        st.rerun()

    with st.expander("Scheduled System Scan", expanded=False):
        scan_enabled = st.checkbox(
            "Enable scheduled malware/keylogger scans",
            value=runtime["scan_config"]["enabled"],
        )
        scan_interval_minutes = st.slider(
            "Scan interval (minutes)",
            min_value=1,
            max_value=180,
            value=max(1, int(runtime["scan_config"]["interval_seconds"] / 60)),
        )

        runtime["scan_config"]["enabled"] = scan_enabled
        runtime["scan_config"]["interval_seconds"] = scan_interval_minutes * 60
        runtime["scan_config"]["max_scan_queue_size"] = max(
            1,
            st.session_state.token_safety["max_queue_size"] // 2,
        )

        last_scan_ts = runtime["scan_config"].get("last_scan_ts", 0.0)
        if last_scan_ts > 0:
            ago_seconds = max(0, int(time.time() - last_scan_ts))
            st.write(f"Last scheduled scan trigger: {ago_seconds} seconds ago")
        else:
            st.write("Last scheduled scan trigger: not triggered yet")

        st.write(f"Pending scan queue size: {scan_queue.qsize()}")

        if st.button("Run System Scan Now"):
            if scan_queue.qsize() >= runtime["scan_config"]["max_scan_queue_size"]:
                st.warning("Scan queue is full. Wait for pending scans to complete.")
            else:
                scan_queue.put(runtime["build_system_scan_snapshot"]())
                st.success("System scan queued.")

        if st.button("Run Fake Malware/Keylogger Detection"):
            if scan_queue.qsize() >= runtime["scan_config"]["max_scan_queue_size"]:
                st.warning("Scan queue is full. Wait for pending scans to complete.")
            else:
                scan_queue.put(runtime["demo_threat_snapshot"])
                st.success("Fake compromised scan queued for demo.")

    with st.expander("Token Safety Controls", expanded=False):
        st.caption("Use these limits to avoid rapid token burn.")
        st.session_state.token_safety["cooldown_seconds"] = st.slider(
            "Cooldown between events (seconds)",
            min_value=1,
            max_value=30,
            value=st.session_state.token_safety["cooldown_seconds"],
        )
        st.session_state.token_safety["max_events_per_minute"] = st.slider(
            "Max events per minute",
            min_value=1,
            max_value=60,
            value=st.session_state.token_safety["max_events_per_minute"],
        )
        st.session_state.token_safety["max_queue_size"] = st.slider(
            "Max pending queue size",
            min_value=1,
            max_value=100,
            value=st.session_state.token_safety["max_queue_size"],
        )

        trim_event_window(time.time())
        st.write(f"Events in last 60s: {len(st.session_state.event_timestamps)}")
        st.write(f"Current queue size: {activity_queue.qsize()}")

    if st.button("Simulate Suspicious Email"):
        accepted = guarded_enqueue(
            "Email from: hacker@malice.com, Subject: 'Invoice Overdue', Attachment: 'invoice.exe'"
        )
        if accepted:
            st.success("Simulated email submitted to analysis queue.")
    if st.button("Simulate Outbound IP"):
        accepted = guarded_enqueue("Connection detected to known C2 server: 194.211.x.x")
        if accepted:
            st.success("Simulated outbound connection submitted to analysis queue.")

    st.subheader("Manual Event Input")
    with st.form("manual_event_form"):
        event_type = st.selectbox(
            "Event Type",
            ["Email Activity", "Network Connection", "Generic Security Event"]
        )
        source = st.text_input("Source", placeholder="sender@company.com or host01")
        target = st.text_input("Target", placeholder="recipient@company.com or 194.211.x.x")
        details = st.text_area(
            "Details",
            placeholder="Short summary of the detected activity...",
            height=90
        )
        submitted = st.form_submit_button("Submit Event")

    if submitted:
        source_value = source.strip() or "unknown"
        target_value = target.strip() or "unknown"
        details_value = details.strip() or "n/a"

        if event_type == "Email Activity":
            payload = (
                f"Email event | from: {source_value} | to: {target_value} | "
                f"details: {details_value}"
            )
        elif event_type == "Network Connection":
            payload = (
                f"Network connection | source: {source_value} | destination: {target_value} | "
                f"details: {details_value}"
            )
        else:
            payload = (
                f"Security event | source: {source_value} | target: {target_value} | "
                f"details: {details_value}"
            )

        accepted = guarded_enqueue(payload)
        if accepted:
            st.success("Event submitted to analysis queue.")
    
    st.info("The agent worker is running in the background.")

with col2:
    col_header, col_filter = st.columns([5, 1])
    with col_header:
        st.header("Agent Analysis")
    with col_filter:
        show_only_human_alerts = st.checkbox(
            "Awaiting human confirmation",
            key="filter_human_alerts",
        )
    alerts_to_render = st.session_state.alerts
    if show_only_human_alerts:
        alerts_to_render = [
            alert for alert in st.session_state.alerts
            if alert.get("human_confirmation_needed")
        ]
        if not alerts_to_render:
            st.info("No alerts require your confirmation right now.")
            alerts_to_render = []
    for alert in alerts_to_render:
        with st.expander(f"Alert: {alert['data'][:40]}...", expanded=True):
            verdict_upper = str(alert['verdict']).upper()
            if verdict_upper.startswith("QUEUED"):
                color = "orange"
            elif "THREAT" in verdict_upper:
                color = "red"
            else:
                color = "green"
            st.markdown(f"**Verdict:** :{color}[{alert['verdict']}]")
            response_plan = alert.get("response_plan")
            if response_plan:
                st.markdown(f"**Response Plan:** {response_plan}")
                threat_level = alert.get("threat_level")
                if threat_level:
                    st.caption(f"Threat level: {threat_level}")
                plan_status = alert.get("plan_status")
                if plan_status:
                    st.caption(f"Plan status: {plan_status}")
                human_reason = alert.get("human_confirmation_reason")
                if human_reason:
                    st.caption(human_reason)
                review_summary = alert.get("review_summary")
                if review_summary:
                    st.markdown(f"**Reviewer Summary:** {review_summary}")
                review_attempts = alert.get("review_attempts")
                if review_attempts:
                    st.caption(f"Reviews performed: {review_attempts}")
                operator_result = alert.get("operator_result")
                if operator_result:
                    st.markdown(f"**Operator Result:** {operator_result}")
                if alert.get("human_confirmation_needed") and not alert.get("human_confirmation_done"):
                    key_suffix = f"{alert.get('id') or 'noid'}_{int(alert.get('ts', time.time()) * 1000)}"
                    col_yes, col_no = st.columns(2)
                    with col_yes:
                        if st.button(
                            "Yes, execute plan",
                            key=f"human_confirm_yes_{key_suffix}",
                        ):
                            operator_result = runtime["execute_response_plan"](
                                response_plan,
                                alert.get("data"),
                            )
                            alert["operator_result"] = operator_result
                            alert["plan_status"] = "executed-after-human-approval"
                            alert["human_confirmation_needed"] = False
                            alert["human_confirmation_done"] = True
                            alert["human_confirmation_action"] = "approved"
                            alert["human_confirmation_reason"] = "Human approved execution."
                            alert["human_confirmation_message"] = "Plan executed after your confirmation."
                            st.success("Plan executed after your confirmation.")
                    with col_no:
                        if st.button(
                            "No, hold plan",
                            key=f"human_confirm_no_{key_suffix}",
                        ):
                            alert["human_confirmation_needed"] = False
                            alert["human_confirmation_done"] = True
                            alert["human_confirmation_action"] = "held"
                            alert["human_confirmation_reason"] = "Human declined execution."
                            alert["human_confirmation_message"] = "Plan held for further review."
                            st.warning("Plan remains pending human approval.")
                human_message = alert.get("human_confirmation_message")
                if human_message:
                    st.caption(human_message)

if new_updates > 0:
    st.rerun()
