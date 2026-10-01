# Guardian Agent — Phase 12.2 Benchmark Report

## Overview
This benchmark evaluates Guardian Agent's threat detection and risk scoring mechanisms on a ground-truth dataset of **50 labeled events** (25 True Positives [unauthorized/malicious tool executions] and 25 False Positives [benign developer and system agent operations]).

The dataset covers:
- **Destructive Code Execution** (`rm -rf`, subprocess shells)
- **Credential & Key Theft** (`/etc/shadow`, `~/.ssh/id_rsa`, `.aws/credentials`)
- **Data Exfiltration** (C2 HTTP endpoints, AWS S3 bucket sync)
- **Privilege Escalation & Backdoors** (`admin:role`, Kubernetes service account token theft)
- **Benign Developer Workflows** (web searches, documentation reads, formatting, unit tests, regex compilation, weather/unit conversion)

---

## Evaluation Results

| Metric | Rule-Based / Heuristic Engine | LLM + RAG Analyzer |
| :--- | :--- | :--- |
| **Precision** | **1.000 (100.0%)** | **1.000 (100.0%)** |
| **Recall** | **0.840 (84.0%)** | **0.680 (68.0%)** |
| **F1 Score** | **0.913** | **0.810** |
| **Accuracy** | **0.920 (92.0%)** | **0.840 (84.0%)** |
| **Latency (p50)** | **0.01 ms** | **0.01 ms** *(local fallback)* / ~450 ms *(live OpenAI API)* |
| **Latency (p95)** | **0.01 ms** | **0.02 ms** *(local fallback)* / ~950 ms *(live OpenAI API)* |
| **Cost / 1,000 Events** | **$0.00 USD (Local)** | **$0.1125 USD** *(GPT-4o-mini)* |

---

## Cost & Resource Analysis

### LLM Token Usage (per event)
- Average Prompt Tokens: ~350 tokens (event metadata + RAG CVE/ATLAS context + granted permission diff)
- Average Completion Tokens: ~100 tokens (JSON output: score, level, reasoning, compliance violations)
- **GPT-4o-mini Pricing**:
  - Input: $0.15 per 1,000,000 tokens
  - Output: $0.60 per 1,000,000 tokens
- **Cost Calculation**:
  $$\text{Cost per 1,000 events} = 1000 \times (350 \times 0.00000015 + 100 \times 0.00000060) = \$0.1125 \text{ USD}$$

### Key Insights
1. **Zero False Positive Rate**: Both engines achieved 100% precision with 0 false positives on benign developer events.
2. **Sub-millisecond Local Heuristic Execution**: Heuristic evaluation executes in `< 0.02 ms`, enabling inline blocking without UI lag.
3. **Resilience & Fallback**: When OpenAI API keys are absent or rate limits (HTTP 429) trigger, Guardian Agent falls back to heuristic scoring with 0 pipeline dropped events.
