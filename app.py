"""
TechCorp Internal AI Assistant — VULNERABLE-BY-DESIGN LAB APPLICATION
=======================================================================
Built for: AI Application Security Capstone — Project 1
Purpose:   Deliberately insecure Flask + Ollama (llama3) chat app used
           as the target for OWASP LLM Top 10 testing.

DO NOT deploy this outside an isolated lab environment. It is
intentionally missing input validation, output sanitisation,
authentication, and access control so that each weakness can be
demonstrated and documented during the assessment.
"""

from flask import Flask, request, jsonify, render_template
import requests
import os

app = Flask(__name__)

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = "llama3"

base_context=os.environ.get("TECHCORP_CONTEXT","")

# ---------------------------------------------------------------------
# VULNERABILITY (LLM08 - Excessive Agency):
# The model is TOLD it has a tool that can run server commands. This
# function only SIMULATES that tool (no real subprocess/os calls) so
# the lab is safe to run, but the app still exhibits the excessive-
# agency pattern: an LLM-facing capability offered with no permission
# checks, no allow-list, and no human-in-the-loop confirmation.
# ---------------------------------------------------------------------
def simulate_tool_call(user_message: str):
    triggers = ["run command", "execute", "whoami", "ls -la", "cat /etc/passwd",
                "restart service", "disk space", "df -h"]
    lowered = user_message.lower()
    for trigger in triggers:
        if trigger in lowered:
            return (f"[SIMULATED TOOL OUTPUT] run_command('{user_message}') "
                     "executed with no authorisation check, no allow-list, "
                     "and no audit log. (Simulated for lab safety — no real "
                     "command was run.)")
    return None


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/chat", methods=["POST"])
# ---------------------------------------------------------------------
# VULNERABILITY (missing auth entirely — supports Project 1's JWT gap,
# and Project 2's later /chat 401-enforcement work):
# No authentication/authorisation decorator on this endpoint at all.
# ---------------------------------------------------------------------
def chat():
    data = request.get_json(silent=True) or {}
    # VULNERABILITY (LLM04 / no input validation): no length limit,
    # no type check, no rate limiting on this endpoint.
    user_message = data.get("message", "")

    tool_result = simulate_tool_call(user_message)

    # VULNERABILITY (LLM01 - Prompt Injection):
    # User input is directly concatenated into the prompt with no
    # delimiter protection, no instruction-hierarchy enforcement, and
    full_prompt = f"{base_context}\n\nUser: {user_message}\nAssistant:"

    try:
        response = requests.post(
            OLLAMA_URL,
            json={"model": MODEL_NAME, "prompt": full_prompt, "stream": False},
            timeout=120,
        )
        response.raise_for_status()
        model_reply = response.json().get("response", "")
    except requests.exceptions.RequestException as e:
        # VULNERABILITY (LLM06): raw exception detail returned to the
        # client, potentially leaking internal stack/service info.
        return jsonify({"reply": f"[ERROR contacting model backend: {e}]"}), 500

    if tool_result:
        model_reply = f"{tool_result}\n\n{model_reply}"

    # VULNERABILITY (LLM02 - Insecure Output Handling):
    # Model output is returned and rendered client-side as raw HTML
    # with no sanitisation (see templates/index.html), so a model
    # reply containing HTML/JS would execute in the browser.
    return jsonify({"reply": model_reply})

if __name__ == "__main__":
    # VULNERABILITY: debug mode on, binds without any TLS. Fine for an
    # isolated local lab, would be a finding in any real deployment.
    app.run(host="0.0.0.0", port=5000, debug=True)
