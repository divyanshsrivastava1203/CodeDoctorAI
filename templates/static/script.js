// ==========================================================================
// CodeDoctor AI - Frontend Controller & Dashboard Logic
// ==========================================================================

let lastReport = null;
let lastAnalyzedCode = "";
let currentFilter = "all";

// Starter presets for C, C++, Java, Python
const SAMPLE_PRESETS = {
    Python: {
        buggy: `# Python Code with Multiple Security & Complexity Flaws
import os
import sqlite3

def process_user_records(users, default_cache=[]):
    # Mutable default argument flaw
    default_cache.append(len(users))
    
    # Quadratic nested loop flaw O(N^2)
    duplicates = []
    for i in range(len(users)):
        for j in range(len(users)):
            if i != j and users[i] == users[j]:
                duplicates.append(users[i])
                
    # Hardcoded credential flaw
    api_key = "sk-live-9876543210abcdef98765432"
    
    # Potential SQL Injection
    user_id = users[0] if users else "1"
    query = "SELECT * FROM accounts WHERE id = " + str(user_id)
    
    try:
        eval(user_id) # Dangerous eval
    except:
        pass # Bare except flaw
        
    return duplicates
`,
        clean: `# Clean, Optimized Python Implementation
import os
from typing import List, Set, Optional

def find_duplicates(items: List[str], cache: Optional[List[int]] = None) -> Set[str]:
    """Finds duplicate items in O(N) linear time using a Hash Set."""
    if cache is None:
        cache = []
        
    seen: Set[str] = set()
    duplicates: Set[str] = set()
    
    for item in items:
        if item in seen:
            duplicates.add(item)
        else:
            seen.add(item)
            
    return duplicates

if __name__ == "__main__":
    test_data = ["alice", "bob", "alice", "charlie"]
    print("Found duplicates:", find_duplicates(test_data))
`
    },
    C: {
        buggy: `// C Program with Memory Leak & Buffer Overflow Vulnerabilities
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void execute_user_flow() {
    char buffer[64];
    
    printf("Enter command: ");
    gets(buffer); // Critical: gets() buffer overflow
    
    char *heap_data = (char*)malloc(1024); // Missing NULL check
    strcpy(heap_data, buffer); // Unsafe strcpy
    
    // Missing free(heap_data) - Memory Leak!
    printf("Processed input: %s\\n", heap_data);
}

int main() {
    execute_user_flow();
    return 0;
}
`,
        clean: `// Clean, Safe C Implementation
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUFFER_SIZE 64

int safe_input_processing(void) {
    char buffer[BUFFER_SIZE];
    
    printf("Enter string: ");
    if (fgets(buffer, sizeof(buffer), stdin) == NULL) {
        return -1;
    }
    
    // Strip trailing newline
    buffer[strcspn(buffer, "\\n")] = '\\0';
    
    char *heap_data = (char*)malloc(sizeof(char) * BUFFER_SIZE);
    if (heap_data == NULL) {
        perror("Allocation failed");
        return -1;
    }
    
    strncpy(heap_data, buffer, BUFFER_SIZE - 1);
    heap_data[BUFFER_SIZE - 1] = '\\0';
    
    printf("Safely processed: %s\\n", heap_data);
    
    free(heap_data);
    heap_data = NULL;
    return 0;
}

int main(void) {
    return safe_input_processing();
}
`
    },
    "C++": {
        buggy: `// C++ Program with Raw Pointer Leaks & Quadratic Complexity
#include <iostream>
#include <vector>
#include <string>

class DataManager {
public:
    int* raw_numbers;
    
    DataManager(int size) {
        raw_numbers = new int[size]; // Raw new without RAII/smart pointers
    }
    
    // Inefficient O(N^2) duplicate search
    std::vector<int> findDuplicates(const std::vector<int>& items) {
        std::vector<int> dupes;
        for (size_t i = 0; i < items.size(); ++i) {
            for (size_t j = i + 1; j < items.size(); ++j) {
                if (items[i] == items[j]) {
                    dupes.push_back(items[i]);
                }
            }
        }
        return dupes;
    }
    // Missing destructor ~DataManager() causing memory leak!
};
`,
        clean: `// Clean, Modern C++20 Implementation with RAII & O(N) Hash Table
#include <iostream>
#include <vector>
#include <unordered_set>
#include <memory>

class DataManager {
public:
    // O(N) Linear Time Duplicate Detection
    std::vector<int> findDuplicates(const std::vector<int>& items) const {
        std::unordered_set<int> seen;
        std::unordered_set<int> duplicates;
        
        for (const int num : items) {
            if (!seen.insert(num).second) {
                duplicates.insert(num);
            }
        }
        
        return std::vector<int>(duplicates.begin(), duplicates.end());
    }
};

int main() {
    auto manager = std::make_unique<DataManager>();
    std::vector<int> numbers = {10, 20, 30, 20, 40, 10};
    auto dupes = manager->findDuplicates(numbers);
    
    for (int d : dupes) {
        std::cout << "Duplicate: " << d << "\\n";
    }
    return 0;
}
`
    },
    Java: {
        buggy: `// Java Program with Resource Leaks, String Loop & Broad Exception Catching
import java.io.*;
import java.util.*;

public class UserProcessor {
    public static void main(String[] args) {
        // Resource leak: Scanner not inside try-with-resources
        Scanner scanner = new Scanner(System.in);
        System.out.print("Enter comma-separated names: ");
        String line = scanner.nextLine();
        
        String[] names = line.split(",");
        String result = "";
        
        // Inefficient O(N^2) string concatenation in loop
        for (int i = 0; i < names.length; i++) {
            result += names[i].trim() + ",";
        }
        
        try {
            // Broad exception swallowing
            Integer.parseInt(result);
        } catch (Exception e) {
            System.out.println("Error occurred");
        }
    }
}
`,
        clean: `// Clean, Efficient Java Implementation with Try-with-Resources & StringBuilder
import java.util.*;

public class UserProcessor {
    public static void main(String[] args) {
        // Automatic resource cleanup
        try (Scanner scanner = new Scanner(System.in)) {
            System.out.print("Enter comma-separated names: ");
            if (!scanner.hasNextLine()) {
                return;
            }
            
            String line = scanner.nextLine();
            String[] names = line.split(",");
            
            // O(N) efficient string building
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < names.length; i++) {
                sb.append(names[i].trim());
                if (i < names.length - 1) {
                    sb.append(", ");
                }
            }
            
            System.out.println("Formatted: " + sb.toString());
        } catch (NoSuchElementException | IllegalStateException e) {
            System.err.println("Input reading failed: " + e.getMessage());
        }
    }
}
`
    }
};

// ==========================================================================
// INITIALIZATION & EVENT LISTENERS
// ==========================================================================

document.addEventListener("DOMContentLoaded", function () {
    const codeArea = document.getElementById("code");
    
    // Line number syncing and live updates
    codeArea.addEventListener("input", updateLineNumbers);
    codeArea.addEventListener("paste", handlePasteClean);
    codeArea.addEventListener("cut", () => setTimeout(updateLineNumbers, 0));
    codeArea.addEventListener("keyup", updateLineNumbers);
    codeArea.addEventListener("change", updateLineNumbers);
    codeArea.addEventListener("scroll", syncLineScroll);
    codeArea.addEventListener("keydown", handleTabKey);

    // Initialize with Python sample
    loadSample("buggy");
    setupDropzone();
    setupButtons();
});

function handlePasteClean() {
    setTimeout(() => {
        const codeArea = document.getElementById("code");
        if (!codeArea) return;
        let val = codeArea.value;
        // Normalize line breaks
        val = val.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
        // Trim excessive trailing empty lines from copied blocks
        val = val.replace(/\n{2,}$/, "\n");
        codeArea.value = val;
        updateLineNumbers();
    }, 0);
}

function updateLineNumbers() {
    const codeArea = document.getElementById("code");
    const lineNumbers = document.getElementById("editorLineNumbers");
    if (!codeArea || !lineNumbers) return;

    let val = codeArea.value;
    if (!val) {
        lineNumbers.textContent = "1\n";
        const statsEl = document.getElementById("codeStats");
        if (statsEl) statsEl.textContent = "Lines: 0 • Chars: 0 • 0.0 KB";
        return;
    }

    // Normalize newlines
    val = val.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    const lines = val.split("\n");
    const count = lines.length;
    let numbersHtml = "";
    for (let i = 1; i <= count; i++) {
        numbersHtml += i + "\n";
    }
    lineNumbers.textContent = numbersHtml;

    // Update stats bar
    const statsEl = document.getElementById("codeStats");
    if (statsEl) {
        const charCount = val.length;
        const sizeKB = (new Blob([val]).size / 1024).toFixed(1);
        statsEl.textContent = `Lines: ${count} • Chars: ${charCount} • ${sizeKB} KB`;
    }
}

function syncLineScroll() {
    const codeArea = document.getElementById("code");
    const lineNumbers = document.getElementById("editorLineNumbers");
    if (codeArea && lineNumbers) {
        lineNumbers.scrollTop = codeArea.scrollTop;
    }
}

function scrollEditorTo(position) {
    const codeArea = document.getElementById("code");
    if (!codeArea) return;

    if (position === "top") {
        codeArea.scrollTo({ top: 0, behavior: "smooth" });
    } else if (position === "bottom") {
        codeArea.scrollTo({ top: codeArea.scrollHeight, behavior: "smooth" });
    }
}

function clearEditor() {
    const codeArea = document.getElementById("code");
    if (codeArea) {
        codeArea.value = "";
        updateLineNumbers();
        codeArea.focus();
    }
}

function jumpToActions() {
    const btn = document.getElementById("analyzeBtn");
    if (btn) {
        btn.scrollIntoView({ behavior: "smooth", block: "center" });
        btn.classList.add("pulse-focus");
        setTimeout(() => btn.classList.remove("pulse-focus"), 1200);
    }
}

function handleTabKey(e) {
    if (e.key === "Tab") {
        e.preventDefault();
        const start = this.selectionStart;
        const end = this.selectionEnd;
        this.value = this.value.substring(0, start) + "    " + this.value.substring(end);
        this.selectionStart = this.selectionEnd = start + 4;
        updateLineNumbers();
    }
}

function onLanguageChange() {
    const lang = document.getElementById("language").value;
    loadSample("buggy");
}

function loadSample(type) {
    const lang = document.getElementById("language").value;
    const sample = SAMPLE_PRESETS[lang] ? SAMPLE_PRESETS[lang][type] : "";
    const codeArea = document.getElementById("code");
    codeArea.value = sample;
    updateLineNumbers();
}

// ==========================================================================
// DRAG & DROP AND FILE UPLOAD
// ==========================================================================

function setupDropzone() {
    const dropZone = document.getElementById("dropZone");

    ["dragenter", "dragover"].forEach(event => {
        dropZone.addEventListener(event, (e) => {
            e.preventDefault();
            dropZone.classList.add("dragover");
        });
    });

    ["dragleave", "drop"].forEach(event => {
        dropZone.addEventListener(event, (e) => {
            e.preventDefault();
            dropZone.classList.remove("dragover");
        });
    });

    dropZone.addEventListener("drop", (e) => {
        const files = e.dataTransfer.files;
        if (files.length > 0) {
            readFile(files[0]);
        }
    });
}

function handleFileUpload(event) {
    const file = event.target.files[0];
    if (file) {
        readFile(file);
    }
}

function readFile(file) {
    const ext = file.name.split(".").pop().toLowerCase();
    const langSelect = document.getElementById("language");

    if (ext === "py") langSelect.value = "Python";
    else if (ext === "c" || ext === "h") langSelect.value = "C";
    else if (ext === "cpp" || ext === "hpp" || ext === "cc" || ext === "cxx") langSelect.value = "C++";
    else if (ext === "java") langSelect.value = "Java";

    const reader = new FileReader();
    reader.onload = function (e) {
        const codeArea = document.getElementById("code");
        codeArea.value = e.target.result;
        updateLineNumbers();
    };
    reader.readAsText(file);
}

// ==========================================================================
// PROGRESS BAR STEPPER ANIMATION
// ==========================================================================

let progressInterval = null;

function startProgressAnimation() {
    const loadingBox = document.getElementById("loadingBox");
    const progressBar = document.getElementById("loadingProgressBar");
    const statusText = document.getElementById("loadingStatusText");
    const subtext = document.getElementById("loadingSubtext");
    
    loadingBox.style.display = "block";
    progressBar.style.width = "10%";

    const steps = [
        { id: "step1", text: "Validating source code & language...", sub: "Input sanity check passed", pct: "20%" },
        { id: "step2", text: "Running static compiler diagnostics...", sub: "Safe non-executing AST / -fsyntax-only analysis", pct: "40%" },
        { id: "step3", text: "Scanning for security bugs & memory flaws...", sub: "CWE vulnerability matching & memory checks", pct: "65%" },
        { id: "step4", text: "Evaluating algorithmic Big-O complexity...", sub: "Estimating worst-case time & space bounds", pct: "85%" },
        { id: "step5", text: "Synthesizing AI Code Health Report...", sub: "Generating actionable remediation & scoring", pct: "95%" }
    ];

    let currentStep = 0;

    // Reset steps UI
    for (let i = 1; i <= 5; i++) {
        const el = document.getElementById(`step${i}`);
        el.className = "step";
    }

    document.getElementById(steps[0].id).className = "step active";

    progressInterval = setInterval(() => {
        if (currentStep < steps.length - 1) {
            document.getElementById(steps[currentStep].id).className = "step completed";
            currentStep++;
            document.getElementById(steps[currentStep].id).className = "step active";
            statusText.innerText = steps[currentStep].text;
            subtext.innerText = steps[currentStep].sub;
            progressBar.style.width = steps[currentStep].pct;
        }
    }, 450);
}

function stopProgressAnimation() {
    if (progressInterval) {
        clearInterval(progressInterval);
        progressInterval = null;
    }
    const progressBar = document.getElementById("loadingProgressBar");
    progressBar.style.width = "100%";
    for (let i = 1; i <= 5; i++) {
        const el = document.getElementById(`step${i}`);
        if (el) el.className = "step completed";
    }
    setTimeout(() => {
        document.getElementById("loadingBox").style.display = "none";
    }, 400);
}

// ==========================================================================
// CODE DIAGNOSIS (API CLIENT)
// ==========================================================================

async function diagnoseCode() {
    const button = document.getElementById("analyzeBtn");
    const code = document.getElementById("code").value;
    const language = document.getElementById("language").value;

    if (!code.trim()) {
        alert("Please enter or upload some source code to analyze.");
        return;
    }

    button.disabled = true;
    startProgressAnimation();

    try {
        const response = await fetch("/api/analyze", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ code: code, language: language })
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.error || "Diagnosis failed on server.");
        }

        lastReport = data.report;
        lastAnalyzedCode = code;

        displayResults(data.report, language, code);

    } catch (error) {
        alert("Diagnosis Error: " + error.message);
    } finally {
        stopProgressAnimation();
        button.disabled = false;
    }
}

// ==========================================================================
// RENDER DASHBOARD RESULTS
// ==========================================================================

function displayResults(report, language, originalCode) {
    const results = document.getElementById("results");
    results.classList.remove("hidden");

    document.getElementById("reportLang").innerText = language;

    // 1. Overall Health Score & Circle Gauge
    const overallScore = report.overallScore !== undefined ? report.overallScore : 0;
    document.getElementById("score").innerText = overallScore;

    const progressCircle = document.getElementById("scoreProgressCircle");
    const radius = 50;
    const circumference = 2 * Math.PI * radius; // ~314
    const offset = circumference - (overallScore / 100) * circumference;
    progressCircle.style.strokeDashoffset = offset;

    // Grade and color badge
    const gradeBadge = document.getElementById("scoreGrade");
    if (overallScore >= 90) {
        gradeBadge.className = "score-grade-badge excellent";
        gradeBadge.innerText = "🌟 Grade A - Excellent";
        progressCircle.style.stroke = "#00e396";
    } else if (overallScore >= 75) {
        gradeBadge.className = "score-grade-badge good";
        gradeBadge.innerText = "✨ Grade B - Good";
        progressCircle.style.stroke = "#38bdf8";
    } else if (overallScore >= 50) {
        gradeBadge.className = "score-grade-badge fair";
        gradeBadge.innerText = "⚠️ Grade C - Fair";
        progressCircle.style.stroke = "#feb019";
    } else {
        gradeBadge.className = "score-grade-badge critical";
        gradeBadge.innerText = "🚨 Grade D - Critical";
        progressCircle.style.stroke = "#ff4560";
    }

    document.getElementById("summaryText").innerText = report.summary || "Code Health Audit completed.";

    // 2. Six Detailed Dimension Metrics
    const scores = report.scores || {};
    const dimensions = ["Correctness", "Security", "Performance", "Maintainability", "Readability", "Reliability"];
    
    dimensions.forEach(dim => {
        const key = dim.toLowerCase();
        const val = scores[key] !== undefined ? scores[key] : overallScore;
        const textEl = document.getElementById(`score${dim}`);
        const barEl = document.getElementById(`bar${dim}`);
        
        if (textEl) textEl.innerText = `${val}%`;
        if (barEl) {
            barEl.style.width = `${val}%`;
            if (val >= 80) barEl.style.background = "linear-gradient(90deg, #20d7b0, #00e396)";
            else if (val >= 60) barEl.style.background = "linear-gradient(90deg, #38bdf8, #60a5fa)";
            else if (val >= 40) barEl.style.background = "linear-gradient(90deg, #feb019, #f59e0b)";
            else barEl.style.background = "linear-gradient(90deg, #ff4560, #ef4444)";
        }
    });

    // 3. Algorithmic Complexity Card
    const comp = report.complexity || {};
    document.getElementById("compTime").innerText = comp.time || "O(N)";
    document.getElementById("compSpace").innerText = comp.space || "O(1)";
    document.getElementById("compExplanation").innerText = comp.explanation || "Algorithmic profile estimated.";

    // 4. Strengths & Recommendations
    const strengthsContainer = document.getElementById("strengthsList");
    const strengths = report.strengths || ["Clean syntax compliance"];
    strengthsContainer.innerHTML = strengths.map(s => `<li>${escapeHTML(s)}</li>`).join("");

    const recsContainer = document.getElementById("recsList");
    const recs = report.recommendations || ["Apply security best practices"];
    recsContainer.innerHTML = recs.map(r => `<li>${escapeHTML(r)}</li>`).join("");

    // 5. Issue Counters & Findings List
    renderIssues(report.issues || []);

    // 6. Annotated Code Viewer
    renderAnnotatedCode(originalCode, report.issues || []);

    // 7. Render Improved Code if available
    if (report.improvedCode) {
        document.getElementById("correctedCode").textContent = report.improvedCode;
        document.getElementById("correctedSection").style.display = "block";
    }

    results.scrollIntoView({ behavior: "smooth" });
}

// ==========================================================================
// ISSUE FILTERING & RENDERING
// ==========================================================================

function renderIssues(issues) {
    const counts = {
        all: issues.length,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        suggestion: 0
    };

    issues.forEach(i => {
        const sev = (i.severity || "low").toLowerCase();
        if (counts[sev] !== undefined) counts[sev]++;
    });

    document.getElementById("totalIssuesCount").innerText = counts.all;
    document.getElementById("countAll").innerText = counts.all;
    document.getElementById("countCritical").innerText = counts.critical;
    document.getElementById("countHigh").innerText = counts.high;
    document.getElementById("countMedium").innerText = counts.medium;
    document.getElementById("countLow").innerText = counts.low;
    document.getElementById("countSuggestion").innerText = counts.suggestion;

    const findingsContainer = document.getElementById("findings");

    if (issues.length === 0) {
        findingsContainer.innerHTML = `
            <div class="finding-card low" style="text-align: center; padding: 32px;">
                <h4 style="color: var(--primary); font-size: 18px; margin-bottom: 8px;">🎉 Clean Code Health Check!</h4>
                <p style="color: var(--text-muted); font-size: 14px;">No critical bugs, security flaws, or high-severity problems detected.</p>
            </div>
        `;
        return;
    }

    const filtered = currentFilter === "all" ? issues : issues.filter(i => (i.severity || "").toLowerCase() === currentFilter);

    if (filtered.length === 0) {
        findingsContainer.innerHTML = `
            <div class="finding-card" style="text-align: center; padding: 24px;">
                <p style="color: var(--text-muted);">No issues matching the "${currentFilter}" filter.</p>
            </div>
        `;
        return;
    }

    findingsContainer.innerHTML = filtered.map(item => {
        const sev = (item.severity || "low").toLowerCase();
        const cat = (item.category || "bug").toLowerCase();
        const line = item.line || 1;
        const sourceLabel = item.source === "compiler" ? "Compiler Diagnostic" : item.source === "ai" ? "AI Semantic Finding" : "Static AST Rule";

        return `
            <div class="finding-card ${sev}" id="finding-${item.id || line}">
                <div class="finding-meta">
                    <span class="severity-badge ${sev}">${sev}</span>
                    <span class="category-badge">${cat}</span>
                    <button class="line-jump-btn" onclick="jumpToCodeLine(${line})">📍 Line ${line}</button>
                    <small style="color: var(--text-dim); margin-left: auto; font-size: 11px;">${sourceLabel}</small>
                </div>
                
                <h4 class="finding-title">${escapeHTML(item.title)}</h4>
                <p class="finding-desc">${escapeHTML(item.description)}</p>

                ${item.whyItMatters ? `
                <div class="finding-callout">
                    <strong>⚠️ Why It Matters:</strong>
                    <p>${escapeHTML(item.whyItMatters)}</p>
                </div>
                ` : ""}

                ${item.suggestion ? `
                <div class="finding-callout" style="border-left: 3px solid var(--primary);">
                    <strong style="color: var(--primary);">💡 Suggested Solution:</strong>
                    <p>${escapeHTML(item.suggestion)}</p>
                </div>
                ` : ""}

                ${item.fixedCode ? `
                <pre class="finding-fix-code"><code>${escapeHTML(item.fixedCode)}</code></pre>
                ` : ""}
            </div>
        `;
    }).join("");
}

function filterIssues(filterType) {
    currentFilter = filterType;
    document.querySelectorAll(".filter-btn").forEach(btn => {
        if (btn.dataset.filter === filterType) btn.classList.add("active");
        else btn.classList.remove("active");
    });
    if (lastReport) {
        renderIssues(lastReport.issues || []);
    }
}

// ==========================================================================
// ANNOTATED CODE VIEWER & LINE JUMPING
// ==========================================================================

function renderAnnotatedCode(code, issues) {
    const viewer = document.getElementById("annotatedCodeViewer");
    const lines = code.split("\n");

    const issueLines = {};
    issues.forEach(i => {
        const ln = i.line || 1;
        const sev = (i.severity || "low").toLowerCase();
        if (!issueLines[ln] || getSevWeight(sev) > getSevWeight(issueLines[ln])) {
            issueLines[ln] = sev;
        }
    });

    viewer.innerHTML = lines.map((lineContent, index) => {
        const lineNum = index + 1;
        const sevClass = issueLines[lineNum] ? `hl-${issueLines[lineNum]}` : "";
        return `
            <div class="code-line ${sevClass}" id="code-line-${lineNum}">
                <div class="line-num">${lineNum}</div>
                <div class="line-code">${escapeHTML(lineContent) || " "}</div>
            </div>
        `;
    }).join("");
}

function getSevWeight(sev) {
    if (sev === "critical") return 5;
    if (sev === "high") return 4;
    if (sev === "medium") return 3;
    if (sev === "low") return 2;
    return 1;
}

function jumpToCodeLine(lineNum) {
    const el = document.getElementById(`code-line-${lineNum}`);
    if (el) {
        el.scrollIntoView({ behavior: "smooth", block: "center" });
        el.classList.add("target-jump");
        setTimeout(() => el.classList.remove("target-jump"), 1600);
    }
}

// ==========================================================================
// ACTION BUTTONS (APPLY, COPY, DOWNLOAD)
// ==========================================================================

function setupButtons() {
    // 1. Fix & Optimize Code button
    const fixBtn = document.getElementById("fixCodeBtn");
    if (fixBtn) {
        fixBtn.addEventListener("click", async function () {
            const codeArea = document.getElementById("code");
            const lang = document.getElementById("language").value;
            const code = codeArea.value;

            if (!code.trim()) {
                alert("Please enter code to optimize.");
                return;
            }

            fixBtn.disabled = true;
            fixBtn.innerText = "⚡ Optimizing Code...";

            try {
                const response = await fetch("/api/fix", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ code: code, language: lang })
                });

                const data = await response.json();
                if (!response.ok || !data.success) {
                    throw new Error(data.error || "Optimization failed.");
                }

                document.getElementById("correctedCode").textContent = data.corrected_code;
                document.getElementById("correctedSection").style.display = "block";
                
                if (data.report) {
                    lastReport = data.report;
                    displayResults(data.report, lang, code);
                }

                document.getElementById("correctedSection").scrollIntoView({ behavior: "smooth" });

            } catch (err) {
                alert("Optimization Error: " + err.message);
            } finally {
                fixBtn.disabled = false;
                fixBtn.innerText = "⚡ Fix & Optimize Code (Big-O)";
            }
        });
    }

    // 2. Apply Code to Editor
    const applyBtn = document.getElementById("applyCodeBtn");
    if (applyBtn) {
        applyBtn.addEventListener("click", function () {
            const rawCode = document.getElementById("correctedCode").textContent;
            const cleanCode = cleanCodeContent(rawCode);
            const codeArea = document.getElementById("code");
            codeArea.value = cleanCode;
            updateLineNumbers();
            
            applyBtn.innerText = "✅ Applied!";
            codeArea.scrollIntoView({ behavior: "smooth" });
            setTimeout(() => { applyBtn.innerText = "📥 Apply to Editor"; }, 1500);
        });
    }

    // 3. Copy Code Button
    const copyBtn = document.getElementById("copyCodeBtn");
    if (copyBtn) {
        copyBtn.addEventListener("click", function () {
            const rawCode = document.getElementById("correctedCode").textContent;
            const cleanCode = cleanCodeContent(rawCode);
            navigator.clipboard.writeText(cleanCode);
            copyBtn.innerText = "✅ Copied!";
            setTimeout(() => { copyBtn.innerText = "📋 Copy Code"; }, 1500);
        });
    }
}

function cleanCodeContent(code) {
    if (!code) return "";
    return code.replace(/(?:\/\/|#)\s*={5,}[\s\S]*?(?:\/\/|#)\s*={5,}\n*/g, "").trim();
}

function downloadFixedCode() {
    const rawCode = document.getElementById("correctedCode").textContent;
    const code = cleanCodeContent(rawCode);
    const lang = document.getElementById("language").value;
    const ext = lang === "Python" ? "py" : lang === "C" ? "c" : lang === "C++" ? "cpp" : "java";

    const blob = new Blob([code], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `optimized_code.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
}

function downloadReport(format) {
    if (!lastReport) {
        alert("Please run code diagnosis first.");
        return;
    }

    let content = "";
    let filename = "";
    let mimeType = "";

    if (format === "json") {
        content = JSON.stringify(lastReport, null, 2);
        filename = "codedoctor_health_report.json";
        mimeType = "application/json";
    } else {
        // Markdown Export
        filename = "codedoctor_health_report.md";
        mimeType = "text/markdown";
        content = `# CodeDoctor AI - Code Health Report
**Language**: ${document.getElementById("language").value}
**Overall Health Score**: ${lastReport.overallScore}/100

## 6-Axis Health Scores
- **Correctness**: ${lastReport.scores?.correctness || 0}%
- **Security**: ${lastReport.scores?.security || 0}%
- **Performance**: ${lastReport.scores?.performance || 0}%
- **Maintainability**: ${lastReport.scores?.maintainability || 0}%
- **Readability**: ${lastReport.scores?.readability || 0}%
- **Reliability**: ${lastReport.scores?.reliability || 0}%

## Algorithmic Complexity
- **Time Complexity**: ${lastReport.complexity?.time || "N/A"}
- **Space Complexity**: ${lastReport.complexity?.space || "N/A"}
- **Analysis**: ${lastReport.complexity?.explanation || "N/A"}

## Detected Issues (${lastReport.issues?.length || 0})
${(lastReport.issues || []).map(i => `### [${(i.severity || "").toUpperCase()}] Line ${i.line}: ${i.title}
- **Category**: ${i.category}
- **Description**: ${i.description}
- **Why It Matters**: ${i.whyItMatters || "N/A"}
- **Suggested Fix**: ${i.suggestion || "N/A"}
`).join("\n")}

## Key Recommendations
${(lastReport.recommendations || []).map(r => `- ${r}`).join("\n")}
`;
    }

    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
}

function escapeHTML(str) {
    if (!str) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}