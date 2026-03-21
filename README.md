# AI Security Assistant

AI-powered system that helps users detect phishing and unsafe actions in real time using agent-based reasoning.

---

## Problem

Non-technical users often:
- click phishing links
- trust suspicious messages
- ignore basic security practices

This leads to real security risks in organizations.

---

## Solution

We built a multi-agent AI system that analyzes user inputs and provides clear, actionable security advice.

The system:
- detects suspicious content (messages, links)
- evaluates risk using AI agents
- explains reasoning in simple terms
- suggests what to do next

---

## Demo

### Example flow

1. User inputs a suspicious message  
2. AI agent analyzes it  
3. System returns risk and advice  

### Example

**Input**
```
You won a prize! Click here to claim it
```

**Output**
```
Risk: HIGH
Reason: common phishing pattern (urgent reward + link)
Advice: do not click the link
```

---

## Architecture

- FastAPI — API layer  
- CrewAI — agent orchestration  
- LLM (OpenAI / etc.) — reasoning  

Agents:
- Detection Agent — identifies suspicious patterns  
- Risk Agent — evaluates severity  
- Advisor Agent — provides recommendations  

---

## Quick Start

```bash
git clone <repo>
cd project

pip install -r requirements.txt
```

Create `.env` file:

```
OPENAI_API_KEY=your_key_here
```

Run:

```bash
crewai run
```

---

## Tech Stack

- Python  
- FastAPI  
- CrewAI  
- LLM API  

---

## Hackathon

Built during Hackathon Turin.

---

## Future Work

- Browser extension  
- Integration with corporate systems  
- Continuous learning from user behavior  
