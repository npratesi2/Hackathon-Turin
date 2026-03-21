#!/usr/bin/env python
import sys
import warnings
import time

from datetime import datetime

from latest_ai_development.crew import LatestAiDevelopment
from fastapi import FastAPI
app = FastAPI()

warnings.filterwarnings("ignore", category=SyntaxWarning, module="pysbd")

# This main file is intended to be a way for you to run your
# crew locally, so refrain from adding unnecessary logic into this file.
# Replace with inputs you want to test with, it will automatically
# interpolate any tasks and agents information

@app.get("/")
def root():
    return {"status": "ok"}


@app.post("/analyze-email")
def analyze_email(email: dict):
    # пока просто заглушка
    return {
        "received": email,
        "message": "pipeline will be here"
    }

def run():
    """
    Run the crew.
    """
    inputs = {
        "passwords": ["123456", "qwerty123", "StrongPass!2024"],
        "login_attempts": [
            "10 failed logins in 1 minute",
            "login from Kazakhstan, then 2 min later from Germany"
        ],
        "breach_data": [
            "user@example.com found in leaked database"
        ],
        "processes": [
            "unknown.exe reading keyboard input",
            "chrome.exe normal activity"
        ],
        "network_logs": [
            "192.168.1.10 -> 100 ports scanned in 10 seconds",
            "outbound traffic to suspicious IP 185.23.44.1"
        ],
        "files": [
            "C:/temp/keylogger.dll",
            "C:/windows/system32/normal.dll"
        ],
        'topic': 'AI LLMs',
        'item': "Email from: hacker@malice.com, Subject: 'Invoice Overdue', Attachment: 'invoice.exe'",
        'current_year': str(datetime.now().year)
    }

    try:
        start_time = time.perf_counter()
        
        # 1. Store the CrewOutput object in a variable
        result = LatestAiDevelopment().crew().kickoff(inputs=inputs)

        end_time = time.perf_counter()
        
        # 2. Extract the raw string text from the object
        final_text = result.raw
        
        # 3. Print the text result clearly
        print("\n\n" + "="*40)
        print("=== FINAL CREW RESULT ===")
        print("="*40 + "\n")
        print(final_text)
        
        # 4. Print the token usage statistics
        print("\n" + "="*40)
        print("=== TOKEN USAGE ===")
        print("="*40 + "\n")
        print(result.token_usage)

        execution_time = end_time - start_time
        print(f"Method execution took: {execution_time:.4f} seconds")
    except Exception as e:
        raise Exception(f"An error occurred while running the crew: {e}")


def train():
    """
    Train the crew for a given number of iterations.
    """
    inputs = {
        "topic": "AI LLMs",
        'current_year': str(datetime.now().year)
    }
    try:
        LatestAiDevelopment().crew().train(n_iterations=int(sys.argv[1]), filename=sys.argv[2], inputs=inputs)

    except Exception as e:
        raise Exception(f"An error occurred while training the crew: {e}")

def replay():
    """
    Replay the crew execution from a specific task.
    """
    try:
        LatestAiDevelopment().crew().replay(task_id=sys.argv[1])

    except Exception as e:
        raise Exception(f"An error occurred while replaying the crew: {e}")

def test():
    """
    Test the crew execution and returns the results.
    """
    inputs = {
        "topic": "AI LLMs",
        "current_year": str(datetime.now().year)
    }

    try:
        LatestAiDevelopment().crew().test(n_iterations=int(sys.argv[1]), eval_llm=sys.argv[2], inputs=inputs)

    except Exception as e:
        raise Exception(f"An error occurred while testing the crew: {e}")

def run_with_trigger():
    """
    Run the crew with trigger payload.
    """
    import json

    if len(sys.argv) < 2:
        raise Exception("No trigger payload provided. Please provide JSON payload as argument.")

    try:
        trigger_payload = json.loads(sys.argv[1])
    except json.JSONDecodeError:
        raise Exception("Invalid JSON payload provided as argument")

    inputs = {
        "crewai_trigger_payload": trigger_payload,
        "topic": "",
        "current_year": ""
    }

    try:
        result = LatestAiDevelopment().crew().kickoff(inputs=inputs)
        return result
    except Exception as e:
        raise Exception(f"An error occurred while running the crew with trigger: {e}")
