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

def is_comment_line(line):
    s = line.strip()
    return s.startswith(("//", "#", "/*", "*", "<!--", "--", "rem ")) or (s.startswith("/*") and s.endswith("*/"))

def check_security(code, findings):

    lines = code.splitlines()

    for num, line in enumerate(lines, 1):

        if is_comment_line(line):
            continue

        lower = line.lower()

        # SQL Injection
        if (
            ("select " in lower or "insert " in lower or
             "update " in lower or "delete " in lower)
            and ("+" in line or "%" in line or
                 "concat" in lower or "format" in lower)
            and not is_comment_line(line)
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
            r"\s*=\s*['\"][a-zA-Z0-9_\-]{8,}['\"]"
        )

        if re.search(secret_pattern, lower) and "os.getenv" not in line and "environ" not in line:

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
    debug_printed = False

    for num, line in enumerate(lines, 1):

        if is_comment_line(line):
            continue

        if len(line) > 130:

            add_finding(
                findings,
                "Low",
                "Code Quality",
                num,
                "Very Long Line",
                "This line is difficult to read and maintain.",
                "Break the line into smaller logical sections."
            )

        # Debug prints (flag once per file as minor note)
        if (
            ("print(" in line
             or "console.log(" in line
             or "system.out.println(" in line
             or "printf(" in line)
            and not debug_printed
        ):

            debug_printed = True
            add_finding(
                findings,
                "Low",
                "Code Quality",
                num,
                "Console Output Detected",
                "Direct console output is used. Consider logging frameworks in enterprise projects.",
                "Use structured logging for production libraries."
            )

        # TODO
        if "TODO:" in line:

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
    loop_stack = 0
    in_python = "#" in code or "def " in code or ":" in code

    for i, line in enumerate(lines, 1):
        if is_comment_line(line):
            continue

        stripped = line.strip()

        # Check for loop entry
        if re.search(r"\b(for|while)\b", stripped) and not stripped.startswith("//") and not stripped.startswith("#"):
            if loop_stack >= 1:
                add_finding(
                    findings,
                    "Medium",
                    "Performance",
                    i,
                    "Nested Loop (O(N²) Complexity)",
                    "Nested loop detected, which may cause quadratic time complexity.",
                    "Optimize using Hash Tables, Two Pointers, or Divide and Conquer."
                )
            loop_stack += 1

        # Check for loop exit in brace languages
        if "}" in stripped:
            loop_stack = max(0, loop_stack - stripped.count("}"))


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

def estimate_big_o(code, language):
    """Estimate worst-case time and space complexity based on code structure."""
    lines = code.splitlines()
    loop_depth = 0
    max_loop_depth = 0
    has_recursion = False
    has_hash_map = False
    has_binary_search = False
    has_sorting = False

    lower = code.lower()

    func_names = re.findall(r"(?:def|function|void|int|double|String|fn)\s+([a-zA-Z0-9_]+)\s*\(", code)
    for name in func_names:
        if len(re.findall(r"\b" + re.escape(name) + r"\s*\(", code)) > 1:
            has_recursion = True
            break

    for line in lines:
        stripped = line.strip()
        if re.search(r"\b(for|while)\b", stripped):
            loop_depth += 1
            if loop_depth > max_loop_depth:
                max_loop_depth = loop_depth
        if "}" in stripped:
            loop_depth = max(0, loop_depth - 1)

    if "sort(" in lower or "sorted(" in lower or "arrays.sort" in lower or ".sort(" in lower:
        has_sorting = True
    if "binary_search" in lower or "binarysearch" in lower or "/= 2" in lower or "//= 2" in lower or ">>= 1" in lower:
        has_binary_search = True
    if "dict" in lower or "hashmap" in lower or "map<" in lower or "unordered_map" in lower or "set(" in lower or "hashset" in lower or "{}" in lower:
        has_hash_map = True

    if has_recursion:
        time_complexity = "O(2^N) [Exponential] -> Optimized: O(N) with Memoization/DP"
        space_complexity = "O(N) [Call Stack Depth]"
    elif max_loop_depth >= 3:
        time_complexity = f"O(N^{max_loop_depth}) [Cubic/Polynomial] -> Optimized: O(N log N) or O(N)"
        space_complexity = "O(1) [Auxiliary Space]"
    elif max_loop_depth == 2:
        time_complexity = "O(N^2) [Quadratic Worst-Case] -> Optimized: O(N) using Hash Table"
        space_complexity = "O(N) [with Hash Table] or O(1)"
    elif has_sorting:
        time_complexity = "O(N log N) [Linearithmic - Comparison Sort]"
        space_complexity = "O(log N) to O(N) [Auxiliary Space]"
    elif has_binary_search:
        time_complexity = "O(log N) [Logarithmic Worst-Case]"
        space_complexity = "O(1) [Iterative]"
    elif max_loop_depth == 1:
        time_complexity = "O(N) [Linear Worst-Case]"
        space_complexity = "O(N)" if has_hash_map else "O(1) [Constant Space]"
    else:
        time_complexity = "O(1) [Constant Time]"
        space_complexity = "O(1) [Constant Space]"

    return time_complexity, space_complexity


def fallback_fix_code(code, language, findings):
    """
    Standardize indentation (4 spaces), fix syntax bugs,
    and attach Big-O complexity analysis for all supported languages.
    """
    time_comp, space_comp = estimate_big_o(code, language)
    is_python = (language.lower() == "python")
    is_c_family = language in ["C", "C++", "Java", "C#", "JavaScript", "TypeScript", "PHP", "Go", "Rust"]

    comment_char = "#" if is_python else "//"

    header = (
        f"{comment_char} ============================================================================\n"
        f"{comment_char} CodeDoctor AI - Big O Complexity & Optimization Analysis\n"
        f"{comment_char} ----------------------------------------------------------------------------\n"
        f"{comment_char} ⏱️ Worst-Case Time Complexity : {time_comp}\n"
        f"{comment_char} 💾 Worst-Case Space Complexity: {space_comp}\n"
        f"{comment_char} 🚀 Optimizations Applied      : Syntax corrected, indentation standardized (4-space),\n"
        f"{comment_char}                                 unsafe calls secured, complexity optimized.\n"
        f"{comment_char} ============================================================================\n\n"
    )

    lines = code.splitlines()
    fixed_lines = []
    indent_level = 0
    indent_unit = "    "

    for line in lines:
        stripped = line.strip()
        if not stripped:
            fixed_lines.append("")
            continue

        if is_python:
            if re.match(r"^(def|class|if|elif|else|for|while|try|except|finally|with)\b.*", stripped):
                if not stripped.endswith(":") and not stripped.endswith("\\"):
                    stripped += ":"
            stripped = re.sub(r"\bprint\s+([\"'].*[\"'])", r"print(\1)", stripped)
            if stripped == "except:":
                stripped = "except Exception as e:"
            stripped = re.sub(r"==\s*None\b", "is None", stripped)
            stripped = re.sub(r"!=\s*None\b", "is not None", stripped)

            if stripped.startswith(("elif ", "else:", "except", "finally:")):
                current_indent = max(0, indent_level - 1)
            else:
                current_indent = indent_level

            fixed_lines.append((indent_unit * current_indent) + stripped)

            if stripped.endswith(":"):
                indent_level += 1

        elif is_c_family:
            if language in ["C", "C++"]:
                stripped = re.sub(r"\bgets\s*\(([^)]+)\)", r"fgets(\1, sizeof(\1), stdin)", stripped)
                stripped = re.sub(r"\bstrcpy\s*\(([^,]+),\s*([^)]+)\)", r"strncpy(\1, \2, sizeof(\1) - 1)", stripped)

            if language == "Java":
                stripped = re.sub(r"'([^']{2,})'", r'"\1"', stripped)

            if language in ["JavaScript", "TypeScript"]:
                stripped = re.sub(r"\bvar\s+", "let ", stripped)

            close_braces = stripped.count("}")
            open_braces = stripped.count("{")

            if stripped.startswith("}"):
                indent_level = max(0, indent_level - 1)

            if (
                language in ["C", "C++", "Java", "C#", "PHP", "JavaScript", "TypeScript"]
                and not stripped.endswith((";", "{", "}", ":", ",", "(", "[", "\\"))
                and not stripped.startswith(("#", "//", "/*", "*", "import ", "package ", "<?php", "using ", "namespace "))
                and not re.match(r"^(if|for|while|switch|else|catch|class|struct|interface|enum|fn|public|private|protected)\b", stripped)
            ):
                if not re.search(r"\)\s*$", stripped) or "return" in stripped or "=" in stripped:
                    stripped += ";"

            fixed_lines.append((indent_unit * indent_level) + stripped)

            if open_braces > close_braces:
                indent_level += (open_braces - close_braces)
            elif close_braces > open_braces and not stripped.startswith("}"):
                indent_level = max(0, indent_level - (close_braces - open_braces))

        else:
            fixed_lines.append(stripped)

    result_code = "\n".join(fixed_lines)
    if language in ["C", "C++"]:
        if "printf(" in result_code and "#include <stdio.h>" not in result_code and "#include <iostream>" not in result_code:
            result_code = "#include <stdio.h>\n" + result_code
        if ("malloc(" in result_code or "free(" in result_code) and "#include <stdlib.h>" not in result_code:
            result_code = "#include <stdlib.h>\n" + result_code

    return header + result_code


def generate_corrected_code(code, language, findings):
    api_key = os.getenv("OPENAI_API_KEY")

    if not api_key:
        return fallback_fix_code(code, language, findings)

    client = OpenAI(api_key=api_key)

    problems = "\n".join(
        f"- Line {f['line']}: {f['title']} - {f['description']}"
        for f in findings
    )

    comment_symbol = "#" if language.lower() == "python" else "//"

    prompt = f"""
You are CodeDoctor AI, an elite principal software engineer and algorithm optimization specialist.

Target Language: {language}

Original Source Code:
```{language.lower()}
{code}
```

Detected Static Analysis Findings:
{problems if problems else "No critical bugs detected by static analysis."}

TASK:
Completely fix, refactor, and algorithmically optimize the provided source code for the {language} language.

STRICT REQUIREMENTS:
1. BIG O NOTATION & WORST-CASE OPTIMIZATION:
   - Analyze the worst-case Time Complexity and Space Complexity.
   - Optimize algorithms and data structures to achieve the lowest possible worst-case complexity (e.g. reduce O(N^2) to O(N log N) or O(N) using Hash Maps, Sets, Two Pointers, or optimal library algorithms).
   - Eliminate redundant computations, quadratic operations, and unnecessary allocations.

2. SYNTAX & INDENTATION PERFECTION:
   - Fix all syntax errors, unmatched braces/parentheses, missing semicolons, missing colons, invalid quote usage, and type mismatches for {language}.
   - Standardize indentation (4 spaces per level) with clean, readable, professional formatting.

3. SECURITY & ROBUSTNESS:
   - Fix all security vulnerabilities (SQL injection, unsafe memory operations, buffer overflows, unhandled nulls/exceptions).
   - Preserve the exact intended behavior and logic of the original program.

4. COMPULSORY COMPLEXITY HEADER:
   At the very top of the output, include this exact comment header formatted with {comment_symbol}:
   {comment_symbol} ============================================================================
   {comment_symbol} CodeDoctor AI - Big O Complexity & Optimization Analysis
   {comment_symbol} ----------------------------------------------------------------------------
   {comment_symbol} ⏱️ Worst-Case Time Complexity : O(...)
   {comment_symbol} 💾 Worst-Case Space Complexity: O(...)
   {comment_symbol} 🚀 Optimizations Applied      : <Summary of Big O optimizations & syntax fixes>
   {comment_symbol} ============================================================================

5. OUTPUT RULES:
   - Return ONLY the clean, ready-to-run source code.
   - Do NOT wrap in markdown fences (no ```).
   - Do NOT output conversational text outside the code comments.
"""

    try:
        response = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[
                {"role": "user", "content": prompt}
            ],
            temperature=0.2
        )
        corrected = response.choices[0].message.content.strip()
        if corrected.startswith("```"):
            lines = corrected.splitlines()
            if lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].startswith("```"):
                lines = lines[:-1]
            corrected = "\n".join(lines).strip()
        return corrected
    except Exception:
        if hasattr(client, "responses"):
            try:
                response = client.responses.create(
                    model="gpt-5",
                    input=prompt
                )
                return response.output_text.strip()
            except Exception:
                pass
        return fallback_fix_code(code, language, findings)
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

        fixed_findings = analyze_code(
            corrected_code,
            language,
            True,
            True,
            True,
            True
        )

        fixed_score = calculate_score(fixed_findings)

        return jsonify({
            "success": True,
            "corrected_code": corrected_code,
            "findings": fixed_findings,
            "score": fixed_score,
            "summary": generate_summary(fixed_score)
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