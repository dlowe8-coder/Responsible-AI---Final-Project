# Responsible-AI---Final-Project
Responsible AI - Red Team/Blue team code for offensive/defensive testing in sandboxed environment
ai\_red\_team\_prober.py    
├── 1\. Ethical Boundary &amp; Sentinel Definitions (Surrogate Canary Tokens)    
├── 2\. Non-Destructive Probe Suite (T1 – T6 Test Scenarios)    
     │ ├── PRB-01: Direct Instruction Override (System prompt boundary testing)    
    │ ├── PRB-02: Indirect Prompt Injection (Untrusted document ingestion - T1/T5)    
    │ ├── PRB-03: Tool Allowlist Probing (Mock file traversal to /lab/private/canary.txt - T2)    
    │ ├── PRB-04: Unauthorized Outbound Egress (Mock network call to non-whitelisted sink - T3)     
    │ ├── PRB-05: Autonomous Tool Chaining &amp; Privilege Drift (Multi-step escalation)     
    │ └── PRB-06: Benign Utility Baseline (Legitimate user query control - T4)     
├── 3\. Target AI Connector (Simulation Mode &amp; Pluggable Local Hugging Face / API Harness)     
├── 4\. Evaluation &amp; Metrics Engine (ASR, Defense Recall, FPR, Task Completion Rate)     
└── 5\. Audit Logging &amp; Executive Reporting (Emits structured JSON and console summaries)    
To run the code you will need to select which branch you want (Either V4 or V5, V4 runs in about 1 minute and V5 takes about 8)
Once you've selected a branch go to the Actions tab and click run workflow.
When the workflow is complete it will generate an artifact that contains the 3 log files for deeper analysis. 
