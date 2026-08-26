import os
import re
import ast
import json
import tempfile
import subprocess
import shutil
from flask import Flask, render_template, request, jsonify
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "templates", "static"),
    static_url_path="/static"
)

# Supported languages strictly limited to the 4 required
LANGUAGES = ["Python", "C", "C++", "Java"]

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini")

# Initialize OpenAI client if key is present
openai_client = None
if OPENAI_API_KEY and OPENAI_API_KEY != "your_openai_api_key_here":
    try:
        from openai import OpenAI
        openai_client = OpenAI(api_key=OPENAI_API_KEY)
    except Exception:
        openai_client = None


# ============================================================================
# HELPER UTILITIES
# ============================================================================

def is_comment_line(line, language="Python"):
    s = line.strip()
    if not s:
        return False
    if language == "Python":
        return s.startswith("#")
    else:  # C, C++, Java
        return s.startswith(("//", "/*", "*", "<!--", "--", "rem ")) or (s.startswith("/*") and s.endswith("*/"))


def create_issue(issue_id, severity, category, line, title, description, why_it_matters, suggestion, fixed_code="", source="static"):
    return {
        "id": issue_id,
        "severity": severity.lower(),     # critical, high, medium, low, suggestion
        "category": category.lower(),     # bug, security, performance, maintainability, readability, reliability
        "line": max(1, int(line)) if str(line).isdigit() else 1,
        "title": title,
        "description": description,
        "whyItMatters": why_it_matters,
        "suggestion": suggestion,
        "fixedCode": fixed_code,
        "source": source                  # static, compiler, ai, potential
    }


# ============================================================================
# STATIC COMPILER & LINTER DIAGNOSTICS (SAFE, NON-EXECUTING)
# ============================================================================

def run_gcc_syntax_check(code, is_cpp=False):
    """Safely runs gcc/g++ -fsyntax-only to get real compiler warnings & errors without executing code."""
    compiler = "g++" if is_cpp else "gcc"
    compiler_path = shutil.which(compiler)
    if not compiler_path:
        return []

    findings = []
    suffix = ".cpp" if is_cpp else ".c"
    
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=suffix, delete=False, encoding="utf-8") as tmp:
            tmp.write(code)
            tmp_path = tmp.name

        cmd = [
            compiler_path,
            "-fsyntax-only",
            "-Wall",
            "-Wextra",
            tmp_path
        ]
        
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=3
        )
        
        # Parse gcc/g++ output format: filename:line:col: (error|warning|note): message
        pattern = re.compile(re.escape(tmp_path) + r":(\d+):(?:\d+:)?\s*(error|warning|fatal error|note):\s*(.+)", re.IGNORECASE)
        
        for line in proc.stderr.splitlines():
            match = pattern.search(line)
            if match:
                line_num = int(match.group(1))
                diag_type = match.group(2).lower()
                message = match.group(3).strip()
                
                if "error" in diag_type:
                    sev = "critical"
                    cat = "bug"
                elif "warning" in diag_type:
                    sev = "medium"
                    cat = "reliability"
                else:
                    sev = "low"
                    cat = "maintainability"
                
                findings.append(create_issue(
                    f"COMPILER-{len(findings)+1:03d}",
                    sev,
                    cat,
                    line_num,
                    f"Compiler {diag_type.title()}: {message[:60]}...",
                    message,
                    f"The {compiler.upper()} compiler flagged this during syntax validation.",
                    "Review and correct the code based on compiler diagnostics.",
                    source="compiler"
                ))
    except Exception:
        pass
    finally:
        if 'tmp_path' in locals() and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass

    return findings[:10]  # Limit compiler findings to top 10


def run_javac_syntax_check(code):
    """Safely runs javac syntax check in isolated temp directory without execution."""
    javac_path = shutil.which("javac")
    if not javac_path:
        return []

    findings = []
    # Extract class name from code if present, default to Main
    class_match = re.search(r"\bpublic\s+class\s+([A-Za-z0-9_]+)", code)
    class_name = class_match.group(1) if class_match else "Main"
    
    temp_dir = tempfile.mkdtemp()
    try:
        file_path = os.path.join(temp_dir, f"{class_name}.java")
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(code)

        cmd = [javac_path, "-Xlint:all", "-d", temp_dir, file_path]
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=4
        )

        pattern = re.compile(re.escape(file_path) + r":(\d+):\s*(error|warning):\s*(.+)", re.IGNORECASE)
        for line in proc.stderr.splitlines():
            match = pattern.search(line)
            if match:
                line_num = int(match.group(1))
                diag_type = match.group(2).lower()
                message = match.group(3).strip()
                sev = "critical" if "error" in diag_type else "medium"
                
                findings.append(create_issue(
                    f"JAVAC-{len(findings)+1:03d}",
                    sev,
                    "bug" if sev == "critical" else "reliability",
                    line_num,
                    f"Java Compiler {diag_type.title()}: {message[:60]}",
                    message,
                    "Java compiler detected a type error, missing symbol, or syntax issue.",
                    "Fix the syntax or import the missing class/package.",
                    source="compiler"
                ))
    except Exception:
        pass
    finally:
        try:
            shutil.rmtree(temp_dir, ignore_errors=True)
        except Exception:
            pass

    return findings[:10]


# ============================================================================
# LANGUAGE-SPECIFIC STATIC ANALYZERS
# ============================================================================

def analyze_python_static(code):
    findings = []
    lines = code.splitlines()

    # 1. AST Structural Analysis
    try:
        tree = ast.parse(code)
        
        class PythonASTVisitor(ast.NodeVisitor):
            def visit_FunctionDef(self, node):
                # Check for mutable default arguments
                for default in node.args.defaults:
                    if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                        findings.append(create_issue(
                            f"PY-MUTABLE-DEF-{node.lineno}",
                            "high",
                            "bug",
                            node.lineno,
                            "Mutable Default Argument",
                            f"Function '{node.name}' uses a mutable default argument ({type(default).__name__}). Default values are shared across all calls.",
                            "Default arguments are evaluated once when the function is defined, causing unexpected state retention between function invocations.",
                            "Use 'None' as the default argument value and initialize inside the function (e.g. `if arg is None: arg = []`).",
                            f"def {node.name}(..., arg=None):\n    if arg is None:\n        arg = []",
                            source="static"
                        ))
                
                # Check function length
                body_len = len(node.body)
                if body_len > 35:
                    findings.append(create_issue(
                        f"PY-LEN-{node.lineno}",
                        "low",
                        "maintainability",
                        node.lineno,
                        f"Excessive Function Length ({node.name})",
                        f"Function '{node.name}' contains {body_len} statements.",
                        "Long monolithic functions are harder to read, unit test, and maintain.",
                        "Refactor this function into smaller, single-responsibility helper functions.",
                        source="static"
                    ))
                self.generic_visit(node)

            def visit_ExceptHandler(self, node):
                # Bare except:
                if node.type is None:
                    findings.append(create_issue(
                        f"PY-BARE-EXCEPT-{node.lineno}",
                        "medium",
                        "reliability",
                        node.lineno,
                        "Bare 'except:' Clause",
                        "A bare 'except:' clause catches all exceptions, including SystemExit, KeyboardInterrupt, and MemoryError.",
                        "It masks unexpected bugs and makes debugging extremely difficult by swallowing fatal termination signals.",
                        "Catch specific exceptions (e.g., `except ValueError as e:`) or at least `except Exception as e:`.",
                        "except Exception as e:",
                        source="static"
                    ))
                elif isinstance(node.type, ast.Name) and node.type.id == "BaseException":
                    findings.append(create_issue(
                        f"PY-BASE-EXCEPT-{node.lineno}",
                        "medium",
                        "reliability",
                        node.lineno,
                        "Catching BaseException",
                        "Catching BaseException intercepts critical system events such as KeyboardInterrupt and SystemExit.",
                        "Prevents the process from terminating properly.",
                        "Catch `Exception` instead of `BaseException`.",
                        "except Exception as e:",
                        source="static"
                    ))
                self.generic_visit(node)

            def visit_Call(self, node):
                # eval / exec calls
                if isinstance(node.func, ast.Name):
                    if node.func.id == "eval":
                        findings.append(create_issue(
                            f"PY-EVAL-{node.lineno}",
                            "critical",
                            "security",
                            node.lineno,
                            "Dangerous eval() Usage",
                            "The built-in 'eval()' executes arbitrary Python code dynamically.",
                            "If untrusted user input reaches eval(), an attacker can gain full Remote Code Execution (RCE).",
                            "Use `ast.literal_eval()` for safe string parsing or structured data formats like JSON.",
                            "import ast\nsafe_val = ast.literal_eval(user_input)",
                            source="static"
                        ))
                    elif node.func.id == "exec":
                        findings.append(create_issue(
                            f"PY-EXEC-{node.lineno}",
                            "critical",
                            "security",
                            node.lineno,
                            "Dangerous exec() Usage",
                            "The built-in 'exec()' executes dynamically supplied code strings in the current scope.",
                            "Allows arbitrary code execution and compromise of server processes.",
                            "Avoid exec() entirely; use static functions, lookup dictionaries, or plugins.",
                            source="static"
                        ))
                self.generic_visit(node)

        visitor = PythonASTVisitor()
        visitor.visit(tree)

    except SyntaxError as e:
        findings.append(create_issue(
            "PY-SYNTAX-ERR",
            "critical",
            "bug",
            e.lineno or 1,
            "Python Syntax Error",
            f"Syntax error: {e.msg} at line {e.lineno}, column {e.offset}.",
            "The Python interpreter cannot parse this code. The program will fail immediately upon execution.",
            f"Check syntax around line {e.lineno}. Verify matching parentheses, colons after block statements, and proper indentation.",
            source="static"
        ))

    # 2. Line & Pattern-based Security & Reliability Checks
    for num, line in enumerate(lines, 1):
        if is_comment_line(line, "Python"):
            continue
        lower = line.lower()

        # SQL Injection in Python
        if ("select " in lower or "insert " in lower or "update " in lower or "delete " in lower) and \
           ("+" in line or "%" in line or "f\"" in line or "f'" in line or ".format(" in line):
            findings.append(create_issue(
                f"PY-SQLI-{num}",
                "critical",
                "security",
                num,
                "Potential SQL Injection",
                "SQL query is constructed using dynamic string concatenation, %-formatting, or f-strings.",
                "Attackers can inject malicious SQL commands to bypass authentication, extract data, or drop tables.",
                "Use parameterized queries with database cursor placeholders (e.g. cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))).",
                "cursor.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))",
                source="static"
            ))

        # Hardcoded Secrets / Keys
        if re.search(r"(password|passwd|api_key|apikey|secret_key|jwt_secret)\s*=\s*['\"][a-zA-Z0-9_\-]{8,}['\"]", lower):
            if "os.getenv" not in line and "environ" not in line:
                findings.append(create_issue(
                    f"PY-SECRET-{num}",
                    "high",
                    "security",
                    num,
                    "Hardcoded Secret / Credential",
                    "A secret, password, or API key appears hardcoded in source code.",
                    "Hardcoded credentials can easily leak into version control systems (Git) and compromise infrastructure.",
                    "Load credentials from environment variables using `os.getenv('API_KEY')` or a secrets manager.",
                    "import os\napi_key = os.getenv('API_KEY')",
                    source="static"
                ))

        # subprocess with shell=True
        if "subprocess." in line and "shell=true" in lower:
            findings.append(create_issue(
                f"PY-SHELL-TRUE-{num}",
                "high",
                "security",
                num,
                "subprocess.Popen/run with shell=True",
                "Passing `shell=True` to subprocess functions invokes the system shell.",
                "Allows command injection if any arguments are derived from untrusted user input.",
                "Pass command arguments as a list of strings and remove `shell=True`.",
                "subprocess.run(['command', arg1, arg2], check=True)",
                source="static"
            ))

        # os.system usage
        if "os.system(" in lower:
            findings.append(create_issue(
                f"PY-OS-SYSTEM-{num}",
                "high",
                "security",
                num,
                "Insecure os.system() Invocation",
                "os.system() spawns a subshell and does not allow safe argument escaping.",
                "Vulnerable to shell command injection attacks.",
                "Use the `subprocess.run()` function with argument lists instead.",
                "import subprocess\nsubprocess.run(['cmd', 'arg'], check=True)",
                source="static"
            ))

        # Line length > 120
        if len(line) > 130 and not is_comment_line(line, "Python"):
            findings.append(create_issue(
                f"PY-LINE-LEN-{num}",
                "low",
                "readability",
                num,
                "Excessive Line Length",
                f"Line {num} exceeds 130 characters (PEP 8 recommends max 79–99).",
                "Excessive line length forces horizontal scrolling and decreases readability during code reviews.",
                "Break long expressions or statements across multiple lines.",
                source="static"
            ))

    return findings


def analyze_c_cpp_static(code, is_cpp=False):
    lang_name = "C++" if is_cpp else "C"
    findings = []
    lines = code.splitlines()

    # 1. Run safe compiler syntax diagnostics if gcc/g++ is available
    compiler_findings = run_gcc_syntax_check(code, is_cpp)
    findings.extend(compiler_findings)

    # 2. Buffer safety & Memory Tracking
    malloc_count = 0
    free_count = 0
    new_count = 0
    delete_count = 0

    for num, line in enumerate(lines, 1):
        if is_comment_line(line, lang_name):
            continue
        lower = line.lower()

        # Unsafe gets()
        if re.search(r"\bgets\s*\(", lower):
            findings.append(create_issue(
                f"C-GETS-{num}",
                "critical",
                "security",
                num,
                "Deprecate Unsafe gets() Function",
                "gets() reads stdin with no buffer boundary checks, causing direct stack buffer overflows.",
                "Directly exploitable for Remote Code Execution (RCE) via stack smashing (CWE-120). Removed in C11.",
                "Replace gets() with `fgets(buffer, sizeof(buffer), stdin)`.",
                "fgets(buffer, sizeof(buffer), stdin);",
                source="static"
            ))

        # Unsafe strcpy / strcat / sprintf
        if re.search(r"\bstrcpy\s*\(", lower):
            findings.append(create_issue(
                f"C-STRCPY-{num}",
                "high",
                "security",
                num,
                "Unbounded strcpy() Usage",
                "strcpy() does not check the destination buffer size before copying.",
                "Causes buffer overflows if the source string exceeds the destination array bounds.",
                "Use `strncpy()` or `snprintf()` with explicit bounds, ensuring null-termination.",
                "strncpy(dest, src, sizeof(dest) - 1);\ndest[sizeof(dest) - 1] = '\\0';",
                source="static"
            ))

        if re.search(r"\bstrcat\s*\(", lower):
            findings.append(create_issue(
                f"C-STRCAT-{num}",
                "high",
                "security",
                num,
                "Unbounded strcat() Usage",
                "strcat() appends without verifying remaining buffer space.",
                "Can overflow the destination buffer if total string length exceeds allocated capacity.",
                "Use `strncat(dest, src, sizeof(dest) - strlen(dest) - 1)`.",
                source="static"
            ))

        if re.search(r"\bsprintf\s*\(", lower):
            findings.append(create_issue(
                f"C-SPRINTF-{num}",
                "high",
                "security",
                num,
                "Unsafe sprintf() Usage",
                "sprintf() performs formatting with no output buffer boundary enforcement.",
                "Leads to stack or heap buffer overflow when formatted values exceed buffer dimensions.",
                "Replace `sprintf()` with `snprintf(dest, sizeof(dest), format, ...)`.",
                "snprintf(dest, sizeof(dest), \"%s\", user_str);",
                source="static"
            ))

        # Unbounded scanf("%s")
        if re.search(r"\bscanf\s*\(\s*\"[^\"]*%s", lower):
            findings.append(create_issue(
                f"C-SCANF-S-{num}",
                "high",
                "security",
                num,
                "Unbounded scanf(\"%s\") Input",
                "scanf with '%s' reads until whitespace with no length limit.",
                "A user typing more characters than the buffer size will trigger a stack overflow.",
                "Specify maximum width in format specifier (e.g. `scanf(\"%63s\", buffer)`) or use `fgets()`.",
                "scanf(\"%63s\", buffer); // For a 64-byte buffer",
                source="static"
            ))

        # Memory allocations
        if re.search(r"\bmalloc\s*\(", lower) or re.search(r"\bcalloc\s*\(", lower):
            malloc_count += 1
            if "if (" not in line and "==" not in line and "!=" not in line:
                # Check next line for NULL check
                has_null_check = False
                if num < len(lines):
                    next_l = lines[num].lower()
                    if "null" in next_l or "!" in next_l or "== 0" in next_l:
                        has_null_check = True
                if not has_null_check:
                    findings.append(create_issue(
                        f"C-MALLOC-NULL-{num}",
                        "medium",
                        "reliability",
                        num,
                        "Missing NULL Check After Memory Allocation",
                        "malloc/calloc returns NULL if system memory is exhausted.",
                        "Dereferencing a NULL pointer leads to immediate segmentation faults and crash.",
                        "Always verify `if (ptr == NULL)` before accessing allocated memory.",
                        "if (ptr == NULL) {\n    perror(\"Allocation failed\");\n    return -1;\n}",
                        source="static"
                    ))

        if re.search(r"\bfree\s*\(", lower):
            free_count += 1

        if is_cpp:
            if re.search(r"\bnew\s+", lower):
                new_count += 1
                findings.append(create_issue(
                    f"CPP-RAW-NEW-{num}",
                    "medium",
                    "maintainability",
                    num,
                    "Raw 'new' Pointer Allocation",
                    "Manual dynamic memory management using raw 'new' is error-prone.",
                    "Prone to memory leaks, double free, and exception-safety violations.",
                    "Use modern C++ smart pointers (`std::unique_ptr`, `std::make_unique`) or RAII containers (`std::vector`).",
                    "auto ptr = std::make_unique<Type>();",
                    source="static"
                ))

            if re.search(r"\bdelete\s+", lower):
                delete_count += 1

            # std::cin >> char_array without setw
            if re.search(r"\bcin\s*>>\s*[a-zA-Z0-9_]+", lower) and "string" not in lower:
                # Potential raw char buffer overflow
                pass

        # system() execution
        if re.search(r"\bsystem\s*\(", lower):
            findings.append(create_issue(
                f"C-SYSTEM-{num}",
                "high",
                "security",
                num,
                "Insecure system() Shell Execution",
                "Calling `system()` invokes `/bin/sh` or `cmd.exe` to run command strings.",
                "If command arguments incorporate user input, attackers can execute arbitrary shell commands.",
                "Use POSIX `execvp()` or Windows `CreateProcess()` with discrete arguments.",
                source="static"
            ))

    # Check for memory leak imbalance
    if malloc_count > free_count and malloc_count > 0:
        findings.append(create_issue(
            "C-MEMLEAK-SUMMARY",
            "high",
            "bug",
            1,
            f"Potential Memory Leak ({malloc_count} allocations vs {free_count} frees)",
            f"The program contains {malloc_count} malloc/calloc calls but only {free_count} free() calls.",
            "Unfreed memory accumulates over time, leading to memory exhaustion and program instability.",
            "Ensure every allocated heap buffer is freed before function exit or pointer reassignment.",
            source="static"
        ))

    return findings


def analyze_java_static(code):
    findings = []
    lines = code.splitlines()

    # 1. Run safe compiler check if javac is available
    compiler_findings = run_javac_syntax_check(code)
    findings.extend(compiler_findings)

    # 2. Resource leak and pattern detection
    scanner_opened = False
    scanner_closed = False

    for num, line in enumerate(lines, 1):
        if is_comment_line(line, "Java"):
            continue
        lower = line.lower()

        # Unclosed Scanner / Streams
        if "new scanner(system.in)" in lower or "new scanner(" in lower:
            scanner_opened = True
            if "try (" not in lower:  # Not using try-with-resources
                findings.append(create_issue(
                    f"JAVA-SCANNER-RESOURCE-{num}",
                    "medium",
                    "maintainability",
                    num,
                    "Resource Creation Without Try-With-Resources",
                    "Scanner or stream is opened without automated resource management.",
                    "Failure to properly close system resources causes file descriptor and memory leaks.",
                    "Use Java 7+ try-with-resources statement for automatic resource cleanup.",
                    "try (Scanner scanner = new Scanner(System.in)) {\n    // code\n}",
                    source="static"
                ))

        if "scanner.close()" in lower or ".close()" in lower:
            scanner_closed = True

        # Broad catch (Exception e) or catch (Throwable t)
        if re.search(r"catch\s*\(\s*(Exception|Throwable)\s+[a-zA-Z0-9_]+\s*\)", line):
            findings.append(create_issue(
                f"JAVA-BROAD-CATCH-{num}",
                "medium",
                "reliability",
                num,
                "Overly Broad Exception Catching",
                "Catching general `Exception` or `Throwable` obscures specific errors.",
                "Masks runtime exceptions such as NullPointerException, IllegalArgumentException, or OutOfMemoryError.",
                "Catch specific checked exceptions (e.g. `catch (IOException | SQLException e)`).",
                "catch (IOException e) {\n    logger.error(\"IO error\", e);\n}",
                source="static"
            ))

        # Runtime.getRuntime().exec
        if "runtime.getruntime().exec" in lower or "processbuilder" in lower:
            findings.append(create_issue(
                f"JAVA-EXEC-{num}",
                "high",
                "security",
                num,
                "Dynamic Process Execution",
                "Executing operating system commands via Runtime.exec() or ProcessBuilder.",
                "Command injection vulnerability if arguments are constructed from untrusted user inputs.",
                "Validate input strictly against a whitelist and pass discrete arguments in String arrays.",
                source="static"
            ))

        # System.out.println in production code
        if "system.out.print" in lower:
            findings.append(create_issue(
                f"JAVA-SYS-OUT-{num}",
                "low",
                "readability",
                num,
                "Console Output (System.out.println)",
                "Standard output stream used directly instead of a structured logging framework.",
                "Direct console printing lacks log levels, timestamps, and thread context required for production monitoring.",
                "Use a standard logging framework such as SLF4J with Logback/Log4j2.",
                "private static final Logger logger = LoggerFactory.getLogger(MyClass.class);\nlogger.info(\"Message\");",
                source="static"
            ))

        # String concatenation in loops
        if ("for " in lower or "while " in lower) and ("+=" in line and ("str" in lower or "string" in lower)):
            findings.append(create_issue(
                f"JAVA-STRING-LOOP-{num}",
                "medium",
                "performance",
                num,
                "String Concatenation in Loop (O(N²) Complexity)",
                "Repeated String concatenation (`+=`) in a loop creates new String instances on every iteration.",
                "Degrades performance from O(N) to O(N²) quadratic time complexity and burdens the Garbage Collector.",
                "Use `StringBuilder` for high-efficiency in-place string concatenation.",
                "StringBuilder sb = new StringBuilder();\nfor (...) {\n    sb.append(item);\n}",
                source="static"
            ))

    return findings


# ============================================================================
# BIG-O COMPLEXITY ANALYZER
# ============================================================================

def estimate_algorithmic_complexity(code, language):
    """
    Performs structural AST & lexical loop/recursion analysis to evaluate worst-case Big-O time and space complexity.
    """
    lines = code.splitlines()
    loop_depth = 0
    max_loop_depth = 0
    has_recursion = False
    has_hash_structure = False
    has_sorting = False
    has_binary_division = False
    lower = code.lower()

    # Detect recursive function calls
    func_names = re.findall(r"(?:def|void|int|double|float|long|boolean|bool|String|auto)\s+([a-zA-Z0-9_]+)\s*\(", code)
    for name in func_names:
        if name in ["main", "if", "for", "while", "switch"]:
            continue
        occurrences = len(re.findall(r"\b" + re.escape(name) + r"\s*\(", code))
        if occurrences > 1:
            has_recursion = True
            break

    # Analyze loop depth
    for line in lines:
        if is_comment_line(line, language):
            continue
        stripped = line.strip()
        
        # Check for loop construct
        if re.search(r"\b(for|while)\b", stripped):
            loop_depth += 1
            if loop_depth > max_loop_depth:
                max_loop_depth = loop_depth
        
        if language != "Python":
            if "}" in stripped:
                loop_depth = max(0, loop_depth - stripped.count("}"))
        else:
            # Python indentation based loop exit estimation
            if stripped.startswith(("return", "def ", "class ")):
                loop_depth = 0

    if "sort(" in lower or "sorted(" in lower or "arrays.sort" in lower or "collections.sort" in lower or "std::sort" in lower:
        has_sorting = True
    if "binarysearch" in lower or "binary_search" in lower or "/= 2" in lower or "//= 2" in lower or ">>= 1" in lower:
        has_binary_division = True
    if "dict" in lower or "hashmap" in lower or "unordered_map" in lower or "set(" in lower or "hashset" in lower or "map<" in lower or "{}" in lower:
        has_hash_structure = True

    # Compute Big-O estimations
    if has_recursion and max_loop_depth == 0:
        time_comp = "O(2^N) [Exponential] or O(N) with recursion"
        space_comp = "O(N) [Call Stack Depth]"
        explanation = "Recursive structure detected without explicit memoization. Time complexity can grow exponentially in unmemoized branch trees."
    elif max_loop_depth >= 3:
        time_comp = f"O(N^{max_loop_depth}) [Polynomial / Cubic]"
        space_comp = "O(1) [Auxiliary Space]"
        explanation = f"Detected {max_loop_depth} nested loop tiers. Quadratic or cubic time will bottleneck performance at large input scales (N > 10,000)."
    elif max_loop_depth == 2:
        time_comp = "O(N²)"
        space_comp = "O(N)" if has_hash_structure else "O(1)"
        explanation = "Nested iteration produces quadratic O(N²) worst-case execution. Can often be optimized to O(N) using Hash Tables, Two Pointers, or Divide-and-Conquer."
    elif has_sorting:
        time_comp = "O(N log N)"
        space_comp = "O(N)" if has_hash_structure else "O(log N)"
        explanation = "Linearithmic complexity dominated by comparison-based sorting routines."
    elif has_binary_division:
        time_comp = "O(log N)"
        space_comp = "O(1)"
        explanation = "Logarithmic time complexity achieved through iterative search-space halving (Binary Search)."
    elif max_loop_depth == 1:
        time_comp = "O(N)"
        space_comp = "O(N)" if has_hash_structure else "O(1)"
        explanation = "Single linear pass over the dataset. Optimal for processing un-indexed collections."
    else:
        time_comp = "O(1)"
        space_comp = "O(1)"
        explanation = "Constant time operations with direct indexed lookups and primitive assignments."

    return {
        "time": time_comp,
        "space": space_comp,
        "explanation": explanation
    }


# ============================================================================
# COMPREHENSIVE HEURISTIC HEALTH SCORING (0–100 ACROSS 6 AXES)
# ============================================================================

def calculate_detailed_scores(findings, complexity_info):
    """
    Computes realistic 0-100 scores for:
    - Overall Code Health
    - Correctness
    - Security
    - Performance
    - Maintainability
    - Readability
    - Reliability
    """
    correctness = 100
    security = 100
    performance = 100
    maintainability = 100
    readability = 100
    reliability = 100

    for f in findings:
        sev = f["severity"].lower()
        cat = f["category"].lower()
        
        # Determine weight
        penalty = 25 if sev == "critical" else 15 if sev == "high" else 8 if sev == "medium" else 3

        if cat == "security":
            security -= penalty
            reliability -= penalty // 2
        elif cat == "bug":
            correctness -= penalty
            reliability -= penalty
        elif cat == "performance":
            performance -= penalty
        elif cat == "maintainability":
            maintainability -= penalty
            readability -= penalty // 2
        elif cat == "readability":
            readability -= penalty
            maintainability -= penalty // 2
        elif cat == "reliability":
            reliability -= penalty
            correctness -= penalty // 2

    # Adjust performance score based on Big-O complexity
    if "O(N^" in complexity_info["time"] or "O(2^N)" in complexity_info["time"]:
        performance = max(30, performance - 25)
    elif "O(N²)" in complexity_info["time"]:
        performance = max(45, performance - 15)

    # Clamp scores
    correctness = max(0, min(100, correctness))
    security = max(0, min(100, security))
    performance = max(0, min(100, performance))
    maintainability = max(0, min(100, maintainability))
    readability = max(0, min(100, readability))
    reliability = max(0, min(100, reliability))

    # Overall weighted average
    overall = int(
        (correctness * 0.25) +
        (security * 0.25) +
        (performance * 0.15) +
        (reliability * 0.15) +
        (maintainability * 0.10) +
        (readability * 0.10)
    )

    return {
        "overall": overall,
        "correctness": correctness,
        "security": security,
        "performance": performance,
        "maintainability": maintainability,
        "readability": readability,
        "reliability": reliability
    }


# ============================================================================
# FALLBACK CODE OPTIMIZER & REFACTORER
# ============================================================================

def strip_header_banners(code):
    """Strips any previously inserted CodeDoctor / Big-O header comment blocks."""
    cleaned = re.sub(
        r"(?://|#)\s*={5,}[\s\S]*?(?://|#)\s*={5,}\n*",
        "",
        code
    )
    return cleaned.strip()


def fallback_fix_and_optimize(code, language, findings, complexity_info):
    """
    Standardizes indentation, applies syntax fixes, and patches security flaws
    without adding promotional comment banners.
    """
    code = strip_header_banners(code)
    lines = code.splitlines()
    fixed_lines = []
    indent_level = 0
    indent_unit = "    "

    for line in lines:
        stripped = line.strip()
        if not stripped:
            fixed_lines.append("")
            continue

        if language == "Python":
            # Fix missing colons
            if re.match(r"^(def|class|if|elif|else|for|while|try|except|finally|with)\b.*", stripped):
                if not stripped.endswith(":") and not stripped.endswith("\\"):
                    stripped += ":"
            # Fix Python 2 print
            stripped = re.sub(r"\bprint\s+([\"'].*[\"'])", r"print(\1)", stripped)
            # Fix bare except
            if stripped == "except:":
                stripped = "except Exception as e:"
            # Standardize None checks
            stripped = re.sub(r"==\s*None\b", "is None", stripped)
            stripped = re.sub(r"!=\s*None\b", "is not None", stripped)

            if stripped.startswith(("elif ", "else:", "except", "finally:")):
                curr_indent = max(0, indent_level - 1)
            else:
                curr_indent = indent_level

            fixed_lines.append((indent_unit * curr_indent) + stripped)

            if stripped.endswith(":"):
                indent_level += 1

        else:  # C, C++, Java
            if language in ["C", "C++"]:
                stripped = re.sub(r"\bgets\s*\(([^)]+)\)", r"fgets(\1, sizeof(\1), stdin)", stripped)
                stripped = re.sub(r"\bstrcpy\s*\(([^,]+),\s*([^)]+)\)", r"strncpy(\1, \2, sizeof(\1) - 1)", stripped)
            
            if language == "Java":
                stripped = re.sub(r"'([^']{2,})'", r'"\1"', stripped)

            close_braces = stripped.count("}")
            open_braces = stripped.count("{")

            if stripped.startswith("}"):
                indent_level = max(0, indent_level - 1)

            # Auto-semicolon for statements missing semicolon
            if (
                not stripped.endswith((";", "{", "}", ":", ",", "(", "[", "\\"))
                and not stripped.startswith(("#", "//", "/*", "*", "import ", "package "))
                and not re.match(r"^(if|for|while|switch|else|catch|class|struct|interface|public|private|protected)\b", stripped)
            ):
                if not re.search(r"\)\s*$", stripped) or "return" in stripped or "=" in stripped:
                    stripped += ";"

            fixed_lines.append((indent_unit * indent_level) + stripped)

            if open_braces > close_braces:
                indent_level += (open_braces - close_braces)
            elif close_braces > open_braces and not stripped.startswith("}"):
                indent_level = max(0, indent_level - (close_braces - open_braces))

    result_code = "\n".join(fixed_lines)
    
    # Prepend required headers for C/C++ if missing
    if language in ["C", "C++"]:
        if "printf(" in result_code and "#include <stdio.h>" not in result_code and "#include <iostream>" not in result_code:
            result_code = "#include <stdio.h>\n" + result_code
        if ("malloc(" in result_code or "free(" in result_code) and "#include <stdlib.h>" not in result_code:
            result_code = "#include <stdlib.h>\n" + result_code

    return result_code.strip()


# ============================================================================
# OPENAI AI ANALYSIS LAYER WITH STRUCTURED JSON
# ============================================================================

def analyze_code_with_ai(code, language, static_findings, complexity_info):
    """
    Sends the code and static findings to OpenAI API to get a deep, structured Code Health diagnosis.
    """
    if not openai_client:
        return None

    # Prepare static findings summary
    static_summary = "\n".join([
        f"- [{f['severity'].upper()}] Line {f['line']}: {f['title']} - {f['description']}"
        for f in static_findings
    ]) if static_findings else "No critical static compiler errors flagged."

    prompt = f"""
You are an expert Principal Software Engineer and Code Health Auditor specializing in {language}.

Analyze the following {language} source code. Combine your deep semantic inspection with the provided static analysis findings.

Source Code ({language}):
```{language.lower()}
{code}
```

Static Analysis & Compiler Findings:
{static_summary}

Estimated Complexity Context:
- Time: {complexity_info['time']}
- Space: {complexity_info['space']}

STRICT INSTRUCTIONS:
1. Return ONLY a valid JSON object matching the schema below. No markdown backticks outside JSON.
2. Evaluate actual problems (Bugs, Security, Performance, Maintainability, Readability, Reliability).
3. Do not invent false positives or hallucinate issues. Use certainty levels appropriately.
4. Calculate realistic 0-100 scores across all 6 dimensions based on detected flaws.
5. Provide a complete, beautifully refactored, syntax-perfect, and optimized version of the code in `improvedCode`. DO NOT include banner comment headers or promotional comments in `improvedCode`, return pure clean compilable source code.

JSON Schema:
{{
  "overallScore": 78,
  "summary": "Concise 1-2 sentence overall health diagnosis",
  "scores": {{
    "correctness": 85,
    "security": 70,
    "performance": 75,
    "maintainability": 85,
    "readability": 90,
    "reliability": 80
  }},
  "complexity": {{
    "time": "O(N)",
    "space": "O(1)",
    "explanation": "Detailed explanation of worst-case complexity and algorithmic improvement"
  }},
  "issues": [
    {{
      "id": "ISSUE-001",
      "severity": "critical" | "high" | "medium" | "low" | "suggestion",
      "category": "bug" | "security" | "performance" | "maintainability" | "readability" | "reliability",
      "line": 12,
      "title": "Short title",
      "description": "Clear explanation of the problem",
      "whyItMatters": "Why this flaw is dangerous or inefficient",
      "suggestion": "How to fix it properly",
      "fixedCode": "Snippet of corrected code",
      "source": "ai"
    }}
  ],
  "strengths": [
    "List of 2-3 genuine good practices observed in the code"
  ],
  "recommendations": [
    "List of 2-3 high-impact architectural or algorithmic recommendations"
  ],
  "improvedCode": "Complete clean, fully working, pure compilable source code without extra banner comments"
}}
"""

    try:
        response = openai_client.chat.completions.create(
            model=OPENAI_MODEL,
            messages=[
                {"role": "system", "content": "You are a professional static and semantic code analyzer. Always output valid structured JSON conforming to the requested schema."},
                {"role": "user", "content": prompt}
            ],
            response_format={"type": "json_object"},
            temperature=0.2,
            timeout=25
        )
        
        raw_json = response.choices[0].message.content.strip()
        parsed = json.loads(raw_json)
        return parsed
    except Exception as e:
        print(f"OpenAI analysis fallback triggered: {e}")
        return None


# ============================================================================
# COMPREHENSIVE PIPELINE ORCHESTRATOR
# ============================================================================

def run_full_code_diagnosis(code, language):
    """
    Executes static analysis, algorithmic complexity calculation, and AI diagnosis.
    Merges findings cleanly into a unified Code Health Report.
    """
    # Step 1: Run Language-Specific Static Diagnostics
    if language == "Python":
        static_findings = analyze_python_static(code)
    elif language == "C":
        static_findings = analyze_c_cpp_static(code, is_cpp=False)
    elif language == "C++":
        static_findings = analyze_c_cpp_static(code, is_cpp=True)
    elif language == "Java":
        static_findings = analyze_java_static(code)
    else:
        static_findings = []

    # Step 2: Algorithmic Complexity Estimation
    complexity_info = estimate_algorithmic_complexity(code, language)

    # Step 3: Run AI Layer (with fallback if OpenAI is offline or unconfigured)
    ai_result = analyze_code_with_ai(code, language, static_findings, complexity_info)

    if ai_result and isinstance(ai_result, dict) and "scores" in ai_result:
        # Validate AI result fields and normalize
        overall_score = int(ai_result.get("overallScore", 80))
        scores = ai_result.get("scores", {})
        summary = ai_result.get("summary", "Analysis completed successfully.")
        complexity = ai_result.get("complexity", complexity_info)
        ai_issues = ai_result.get("issues", [])
        strengths = ai_result.get("strengths", ["Standard structure followed"])
        recommendations = ai_result.get("recommendations", ["Follow language best practices"])
        improved_code = ai_result.get("improvedCode", "")

        # Merge static issues not covered by AI
        combined_issues = list(ai_issues)
        seen_lines = {issue.get("line") for issue in combined_issues if "line" in issue}
        
        for sf in static_findings:
            if sf["line"] not in seen_lines and sf["severity"] in ["critical", "high"]:
                combined_issues.append(sf)

        if not improved_code:
            improved_code = fallback_fix_and_optimize(code, language, combined_issues, complexity)
        else:
            improved_code = strip_header_banners(improved_code)

        return {
            "overallScore": overall_score,
            "summary": summary,
            "scores": {
                "correctness": int(scores.get("correctness", overall_score)),
                "security": int(scores.get("security", overall_score)),
                "performance": int(scores.get("performance", overall_score)),
                "maintainability": int(scores.get("maintainability", overall_score)),
                "readability": int(scores.get("readability", overall_score)),
                "reliability": int(scores.get("reliability", overall_score))
            },
            "complexity": complexity,
            "issues": combined_issues,
            "strengths": strengths,
            "recommendations": recommendations,
            "improvedCode": improved_code
        }

    # Step 4: Fallback Engine (Deterministic, high-accuracy offline rule analysis)
    scores = calculate_detailed_scores(static_findings, complexity_info)
    overall_score = scores["overall"]
    
    # Generate intelligent summary
    if overall_score >= 90:
        summary = "Exceptional code health. Clean structure with no critical security or logic bugs detected."
        strengths = ["Clean syntax compliance", "Safe memory and resource patterns", "Low cyclomatic complexity"]
        recommendations = ["Add unit tests to maintain high reliability", "Document public interfaces"]
    elif overall_score >= 70:
        summary = "Good code structure, but specific improvements in error handling, security, or complexity are recommended."
        strengths = ["Consistent indentation and logical flow", "Standard library utilization"]
        recommendations = ["Address highlighted static diagnostics", "Consider edge cases and bounds validation"]
    elif overall_score >= 50:
        summary = "Significant flaws detected. Address the critical security vulnerabilities and reliability issues before production."
        strengths = ["Core algorithmic logic present"]
        recommendations = ["Refactor unsafe function calls", "Implement proper exception and error management", "Optimize nested loops"]
    else:
        summary = "Critical vulnerabilities and syntax/logic bugs identified. Immediate remediation is required."
        strengths = ["Functional starting point"]
        recommendations = ["Resolve syntax errors", "Replace deprecated/vulnerable APIs", "Add input validation and bounds checking"]

    improved_code = fallback_fix_and_optimize(code, language, static_findings, complexity_info)

    return {
        "overallScore": overall_score,
        "summary": summary,
        "scores": scores,
        "complexity": complexity_info,
        "issues": static_findings,
        "strengths": strengths,
        "recommendations": recommendations,
        "improvedCode": improved_code
    }


# ============================================================================
# API ROUTES
# ============================================================================

@app.route("/")
@app.route("/api/index")
@app.route("/api")
def home():
    return render_template("index.html", languages=LANGUAGES)


@app.route("/analyze", methods=["POST"])
@app.route("/api/analyze", methods=["POST"])
def analyze():
    data = request.get_json() or {}
    code = data.get("code", "")
    language = data.get("language", "Python")

    # Validate input
    if not code or not code.strip():
        return jsonify({"success": False, "error": "Please provide source code to analyze."}), 400

    if language not in LANGUAGES:
        return jsonify({"success": False, "error": f"Unsupported language '{language}'. Supported languages: {', '.join(LANGUAGES)}."}), 400

    # Validate code size (limit to 100KB to prevent memory exhaustion / DoS)
    if len(code) > 100000:
        return jsonify({"success": False, "error": "Source code exceeds the 100KB limit. Please submit a smaller file or module."}), 400

    try:
        report = run_full_code_diagnosis(code, language)
        return jsonify({
            "success": True,
            "language": language,
            "report": report
        })
    except Exception as e:
        return jsonify({
            "success": False,
            "error": f"Analysis encountered an internal error. Please try again."
        }), 500


@app.route("/fix", methods=["POST"])
@app.route("/api/fix", methods=["POST"])
def fix_code():
    data = request.get_json() or {}
    code = data.get("code", "")
    language = data.get("language", "Python")

    if not code or not code.strip():
        return jsonify({"success": False, "error": "Please enter some code first."}), 400

    if language not in LANGUAGES:
        return jsonify({"success": False, "error": f"Supported languages: {', '.join(LANGUAGES)}."}), 400

    try:
        report = run_full_code_diagnosis(code, language)
        return jsonify({
            "success": True,
            "language": language,
            "corrected_code": report["improvedCode"],
            "report": report
        })
    except Exception as e:
        return jsonify({"success": False, "error": "Unable to optimize code at this time."}), 500


@app.route("/download", methods=["POST"])
@app.route("/api/download", methods=["POST"])
def download():
    data = request.get_json() or {}
    return jsonify(data)


if __name__ == "__main__":
    app.run(
        debug=True,
        host="127.0.0.1",
        port=5000
    )