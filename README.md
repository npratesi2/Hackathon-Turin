# AI Security Assistant

Autonomous multi-agent cybersecurity system that protects SMEs from phishing and unsafe user behavior in real time.

---

## Problem

Small and medium-sized businesses (SMEs) are highly vulnerable to cyberattacks:

- 43% of cyberattacks target SMEs
- 60% go out of business within 6 months after a breach
- Most lack budget for dedicated cybersecurity teams

Employees are constantly exposed to:
- phishing emails
- malicious links
- social engineering

SMEs cannot afford enterprise-grade protection.

---

## Solution

We built an autonomous multi-agent cybersecurity system that provides enterprise-level protection at SME scale.

The system:
- continuously monitors user inputs and activity
- detects threats (phishing, suspicious messages, unsafe behavior)
- analyzes risk using AI agents
- escalates only critical decisions to a human supervisor

This reduces noise and removes the need for a full security team.

## Human in the Loop

The system introduces a new role: **Agent Supervisor**

- receives only high-risk alerts
- reviews edge cases
- makes final decisions when needed

Employees are no longer responsible for security — agents handle it automatically.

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

## Value

- Reduces the need for expensive cybersecurity teams
- Protects non-technical employees automatically
- Filters noise and highlights only critical threats
- Makes enterprise-grade security accessible to SMEs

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
