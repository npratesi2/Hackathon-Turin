import streamlit as st
import threading
import queue
import time
import os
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


@st.cache_resource
def get_runtime():
    activity_queue = queue.Queue()
    result_queue = queue.Queue()

    security_agent = Agent(
        role='SOC Analyst',
        goal='Identify if activity is malicious.',
        backstory='Security expert specializing in rapid threat triage.',
        llm=ACTIVE_MODEL,
        verbose=True
    )

    def crew_worker():
        while True:
            item = activity_queue.get()
            try:
                if item is None:
                    return

                task = Task(
                    description=f"Analyze: {item}. Is this a threat? Return ONLY: 'SAFE' or 'THREAT' followed by a short reason.",
                    expected_output="Short verdict string.",
                    agent=security_agent
                )
                crew = Crew(agents=[security_agent], tasks=[task])
                result = crew.kickoff()
                verdict = getattr(result, "raw", str(result))
                result_queue.put({"data": item, "verdict": verdict, "ts": time.time()})
            except Exception as exc:
                result_queue.put({"data": item, "verdict": f"ERROR: {exc}", "ts": time.time()})
            finally:
                activity_queue.task_done()

    thread = threading.Thread(target=crew_worker, daemon=True)
    thread.start()

    return {
        "activity_queue": activity_queue,
        "result_queue": result_queue,
        "worker_thread": thread,
    }


runtime = get_runtime()
activity_queue = runtime["activity_queue"]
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

    activity_queue.put(payload)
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
        st.session_state.alerts.insert(0, result)
        updates += 1
    return updates


new_updates = drain_results()
st.title("🛡️ Network Sentinel")

col1, col2 = st.columns([1, 2])

with col1:
    st.header("Activity Feed")
    st.caption(f"Model: {ACTIVE_MODEL}")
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
    if st.button("Refresh Analysis"):
        st.rerun()

with col2:
    st.header("Agent Analysis")
    for alert in st.session_state.alerts:
        with st.expander(f"Alert: {alert['data'][:40]}...", expanded=True):
            color = "red" if "THREAT" in str(alert['verdict']).upper() else "green"
            st.markdown(f"**Verdict:** :{color}[{alert['verdict']}]")

if new_updates > 0:
    st.rerun()
