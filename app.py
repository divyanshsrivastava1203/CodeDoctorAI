from flask import Flask, render_template, request, jsonify
import ast
import re
import json

from openai import OpenAI
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "templates", "static"),
    static_url_path="/static"
)

LANGUAGES = [
    "Python",
    "C",
    "C++",
    "Java",
    "JavaScript",
    "TypeScript",
    "C#",
    "Go",
    "Rust",
    "PHP"
]


def add_finding(findings, severity, category, line, title,
                description, recommendation):

    findings.append({
        "severity": severity,
        "category": category,
        "line": line,
        "title": title,
        "description": description,
        "recommendation": recommendation
    })


# --------------------------------------------------
# SECURITY ANALYSIS
# --------------------------------------------------

def check_security(code, findings):

    lines = code.splitlines()

    for num, line in enumerate(lines, 1):

        lower = line.lower()

        # SQL Injection
        if (
            ("select " in lower or "insert " in lower or
             "update " in lower or "delete " in lower)
            and ("+" in line or "%" in line or
                 "concat" in lower or "format" in lower)
        ):
            add_finding(
                findings,
                "Critical",
                "Security",
                num,
                "Possible SQL Injection",
                "SQL query appears to be constructed dynamically.",
                "Use parameterized queries or prepared statements."
            )

        # Hardcoded passwords / API keys
        secret_pattern = (
            r"(password|passwd|api_key|apikey|secret|token)"
            r"\s*=\s*['\"]"
        )

        if re.search(secret_pattern, lower):

            add_finding(
                findings,
                "High",
                "Security",
                num,
                "Possible Hardcoded Secret",
                "A password, API key or secret appears in source code.",
                "Use environment variables or a secure secret manager."
            )

        # eval
        if re.search(r"\beval\s*\(", lower):

            add_finding(
                findings,
                "High",
                "Security",
                num,
                "Dangerous eval() Usage",
                "eval() can execute dynamically supplied code.",
                "Avoid eval() and use safe parsing."
            )

        # exec
        if re.search(r"\bexec\s*\(", lower):

            add_finding(
                findings,
                "High",
                "Security",
                num,
                "Dangerous exec() Usage",
                "exec() may execute arbitrary code.",
                "Avoid exec() with untrusted input."
            )

        # Password logging
        if (
            "password" in lower
            and (
                "print(" in lower
                or "console.log" in lower
                or "printf" in lower
                or "system.out.print" in lower
            )
        ):

            add_finding(
                findings,
                "High",
                "Security",
                num,
                "Sensitive Information Exposure",
                "Password or sensitive data may be exposed in logs.",
                "Never log passwords, tokens or credentials."
            )


# --------------------------------------------------
# CODE QUALITY
# --------------------------------------------------

def check_quality(code, findings):

    lines = code.splitlines()

    for num, line in enumerate(lines, 1):

        if len(line) > 120:

            add_finding(
                findings,
                "Low",
                "Code Quality",
                num,
                "Very Long Line",
                "This line is difficult to read and maintain.",
                "Break the line into smaller logical sections."
            )

        # Debug prints
        if (
            "print(" in line
            or "console.log(" in line
            or "system.out.println(" in line
            or "printf(" in line
        ):

            add_finding(
                findings,
                "Low",
                "Code Quality",
                num,
                "Debug Output Detected",
                "Direct console output may be unsuitable for production.",
                "Use a proper logging framework."
            )

        # TODO
        if "TODO" in line.upper():

            add_finding(
                findings,
                "Low",
                "Maintainability",
                num,
                "TODO Found",
                "This code contains unfinished work.",
                "Complete or remove the TODO before production."
            )


# --------------------------------------------------
# PYTHON ANALYZER
# --------------------------------------------------

def check_python(code, findings):

    try:

        tree = ast.parse(code)

        for node in ast.walk(tree):

            if isinstance(node, ast.FunctionDef):

                if len(node.body) > 30:

                    add_finding(
                        findings,
                        "Medium",
                        "Maintainability",
                        node.lineno,
                        "Large Function",
                        f"Function '{node.name}' is very large.",
                        "Break it into smaller functions."
                    )

            if isinstance(node, ast.ExceptHandler):

                if node.type is None:

                    add_finding(
                        findings,
                        "Medium",
                        "Bug",
                        node.lineno,
                        "Bare Exception Handler",
                        "Bare except can hide unexpected errors.",
                        "Catch specific exceptions."
                    )

    except SyntaxError as error:

        add_finding(
            findings,
            "Critical",
            "Bug",
            error.lineno or 1,
            "Python Syntax Error",
            str(error),
            "Fix the syntax error before running the program."
        )


# --------------------------------------------------
# C / C++ ANALYZER
# --------------------------------------------------

def check_c_cpp(code, findings):

    lines = code.splitlines()

    for num, line in enumerate(lines, 1):

        lower = line.lower()

        # gets
        if re.search(r"\bgets\s*\(", lower):

            add_finding(
                findings,
                "Critical",
                "Security",
                num,
                "Unsafe gets() Function",
                "gets() can cause buffer overflow.",
                "Use fgets() with a proper buffer size."
            )

        # strcpy
        if re.search(r"\bstrcpy\s*\(", lower):

            add_finding(
                findings,
                "High",
                "Security",
                num,
                "Unsafe strcpy() Usage",
                "strcpy() may cause buffer overflow.",
                "Use strncpy() or safer bounded alternatives."
            )

        # scanf without width
        if "scanf(" in lower and "%s" in lower:

            add_finding(
                findings,
                "High",
                "Security",
                num,
                "Unsafe scanf() Input",
                "Unbounded string input may overflow the buffer.",
                "Specify a maximum field width or use fgets()."
            )

        # malloc without free
        if "malloc(" in lower:

            add_finding(
                findings,
                "Medium",
                "Memory",
                num,
                "Dynamic Memory Allocation",
                "Allocated memory must be released properly.",
                "Ensure every malloc() has a corresponding free()."
            )

        # system()
        if re.search(r"\bsystem\s*\(", lower):

            add_finding(
                findings,
                "High",
                "Security",
                num,
                "system() Usage",
                "system() can execute operating-system commands.",
                "Avoid system() with user-controlled input."
            )


# --------------------------------------------------
# JAVA ANALYZER
# --------------------------------------------------

def check_java(code, findings):

    lines = code.splitlines()

    for num, line in enumerate(lines, 1):

        lower = line.lower()

        if "system.out.println" in lower:

            add_finding(
                findings,
                "Low",
                "Code Quality",
                num,
                "Console Output",
                "Direct console output is present.",
                "Use a logging framework for production applications."
            )

        if "catch (exception" in lower:

            add_finding(
                findings,
                "Medium",
                "Bug",
                num,
                "Broad Exception Handling",
                "Catching Exception can hide specific errors.",
                "Catch specific exception types."
            )

        if "runtime.getruntime().exec" in lower:

            add_finding(
                findings,
                "High",
                "Security",
                num,
                "Command Execution",
                "The application executes operating-system commands.",
                "Avoid dynamic command execution with user input."
            )


# --------------------------------------------------
# JAVASCRIPT / TYPESCRIPT
# --------------------------------------------------

def check_javascript(code, findings):

    lines = code.splitlines()

    for num, line in enumerate(lines, 1):

        lower = line.lower()

        if "innerhtml" in lower:

            add_finding(
                findings,
                "High",
                "Security",
                num,
                "Potential XSS Vulnerability",
                "innerHTML may allow untrusted HTML or script injection.",
                "Prefer textContent or sanitize untrusted HTML."
            )

        if re.search(r"\beval\s*\(", lower):

            add_finding(
                findings,
                "High",
                "Security",
                num,
                "Dangerous eval()",
                "eval() can execute arbitrary JavaScript.",
                "Avoid eval() and use safe alternatives."
            )

        if "console.log(" in lower:

            add_finding(
                findings,
                "Low",
                "Code Quality",
                num,
                "Console Log Detected",
                "Debug logging is present.",
                "Remove unnecessary console logs before production."
            )


# --------------------------------------------------
# PHP
# --------------------------------------------------

def check_php(code, findings):

    lines = code.splitlines()

    for num, line in enumerate(lines, 1):

        lower = line.lower()

        if "$_get[" in lower or "$_post[" in lower:

            if "query" in lower or "select" in lower:

                add_finding(
                    findings,
                    "Critical",
                    "Security",
                    num,
                    "Possible SQL Injection",
                    "User input may be directly used in a database query.",
                    "Use PDO prepared statements."
                )

        if "eval(" in lower:

            add_finding(
                findings,
                "High",
                "Security",
                num,
                "Dangerous eval()",
                "eval() executes dynamically supplied PHP code.",
                "Avoid eval()."
            )


# --------------------------------------------------
# GO / RUST / C#
# --------------------------------------------------

def check_general_languages(code, findings, language):

    lines = code.splitlines()

    for num, line in enumerate(lines, 1):

        lower = line.lower()

        if language == "Go" and "fmt.println" in lower:

            add_finding(
                findings,
                "Low",
                "Code Quality",
                num,
                "Console Output",
                "Console output detected.",
                "Use structured logging in production."
            )

        if language == "Rust" and "unwrap()" in lower:

            add_finding(
                findings,
                "Medium",
                "Reliability",
                num,
                "unwrap() Detected",
                "unwrap() may panic if the value is unavailable.",
                "Handle the Result or Option safely."
            )

        if language == "C#" and "console.writeline" in lower:

            add_finding(
                findings,
                "Low",
                "Code Quality",
                num,
                "Console Output",
                "Console output detected.",
                "Use a logging framework in production."
            )


# --------------------------------------------------
# PERFORMANCE
# --------------------------------------------------

def check_performance(code, findings):

    lines = code.splitlines()

    for i, line in enumerate(lines):

        if re.match(r"^\s*(for|while)\b", line):

            for next_line in lines[i + 1:i + 12]:

                if re.match(r"^\s*(for|while)\b", next_line):

                    add_finding(
                        findings,
                        "Medium",
                        "Performance",
                        i + 1,
                        "Nested Loop Detected",
                        "Nested loops may result in O(n²) or worse complexity.",
                        "Consider optimizing the algorithm using sets, maps or better algorithms."
                    )

                    break


# --------------------------------------------------
# MAIN ANALYZER
# --------------------------------------------------

def analyze_code(code, language, security, bugs, quality, performance):

    findings = []

    if security:
        check_security(code, findings)

    if quality:
        check_quality(code, findings)

    if language == "Python" and bugs:
        check_python(code, findings)

    elif language in ["C", "C++"] and bugs:
        check_c_cpp(code, findings)

    elif language == "Java" and bugs:
        check_java(code, findings)

    elif language in ["JavaScript", "TypeScript"] and bugs:
        check_javascript(code, findings)

    elif language == "PHP" and bugs:
        check_php(code, findings)

    elif language in ["Go", "Rust", "C#"] and bugs:
        check_general_languages(code, findings, language)

    if performance:
        check_performance(code, findings)

    # Remove duplicate findings
    unique_findings = []
    seen = set()

    for finding in findings:

        key = (
            finding["severity"],
            finding["category"],
            finding["line"],
            finding["title"]
        )

        if key not in seen:
            seen.add(key)
            unique_findings.append(finding)

    return unique_findings


# --------------------------------------------------
# SCORE
# --------------------------------------------------

def generate_corrected_code(code, language, findings):

    problems = "\n".join(
        f"- Line {f['line']}: {f['title']} - {f['description']}"
        for f in findings
    )

    prompt = f"""
You are CodeDoctor AI, an expert software engineer.

Programming language:
{language}

Original code:
{code}

Detected problems:
{problems if problems else "No problems detected by static analysis."}

Fix the code.

Requirements:
1. Fix syntax errors.
2. Fix bugs.
3. Fix security vulnerabilities.
4. Improve code quality where necessary.
5. Preserve the original purpose of the program.
6. Return the COMPLETE corrected source code.
7. Do not explain anything.
8. Do not use markdown code fences.
"""

    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise ValueError("OPENAI_API_KEY is not configured. Please set the OPENAI_API_KEY environment variable in your Vercel project settings.")

    client = OpenAI(api_key=api_key)

    try:
        response = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[
                {"role": "user", "content": prompt}
            ]
        )
        return response.choices[0].message.content.strip()
    except Exception:
        if hasattr(client, "responses"):
            response = client.responses.create(
                model="gpt-5",
                input=prompt
            )
            return response.output_text.strip()
        raise
def calculate_score(findings):

    score = 100

    penalties = {
        "Critical": 25,
        "High": 15,
        "Medium": 8,
        "Low": 3
    }

    for finding in findings:
        score -= penalties.get(finding["severity"], 0)

    return max(score, 0)


def generate_summary(score):

    if score >= 90:
        return "Excellent code health. Only minor improvements are recommended."

    if score >= 75:
        return "Good code, but some improvements are recommended."

    if score >= 50:
        return "Important issues were detected. Fix them before production."

    return "Serious issues detected. Immediate fixes are recommended."


# --------------------------------------------------
# ROUTES
# --------------------------------------------------

@app.route("/")
@app.route("/api/index")
@app.route("/api")
def home():
    return render_template(
        "index.html",
        languages=LANGUAGES
    )


@app.route("/analyze", methods=["POST"])
@app.route("/api/analyze", methods=["POST"])
def analyze():

    data = request.get_json()

    code = data.get("code", "")
    language = data.get("language", "Python")

    security = data.get("security", True)
    bugs = data.get("bugs", True)
    quality = data.get("quality", True)
    performance = data.get("performance", True)

    if not code.strip():

        return jsonify({
            "error": "Please enter some code."
        }), 400

    findings = analyze_code(
        code,
        language,
        security,
        bugs,
        quality,
        performance
    )

    score = calculate_score(findings)

    return jsonify({
        "language": language,
        "score": score,
        "summary": generate_summary(score),
        "findings": findings
    })


@app.route("/download", methods=["POST"])
@app.route("/api/download", methods=["POST"])
def download():

    data = request.get_json()

    return jsonify(data)


# --------------------------------------------------
# RUN
# --------------------------------------------------

@app.route("/fix", methods=["POST"])
@app.route("/api/fix", methods=["POST"])
def fix_code():

    data = request.get_json()

    code = data.get("code", "")
    language = data.get("language", "Python")

    if not code.strip():

        return jsonify({
            "error": "Please enter some code."
        }), 400

    findings = analyze_code(
        code,
        language,
        True,
        True,
        True,
        True
    )

    try:

        corrected_code = generate_corrected_code(
            code,
            language,
            findings
        )

        return jsonify({
            "success": True,
            "corrected_code": corrected_code,
            "findings": findings
        })

    except Exception as e:

        return jsonify({
            "success": False,
            "error": str(e)
        }), 500
if __name__ == "__main__":

    app.run(
        debug=True,
        host="127.0.0.1",
        port=5000
    )